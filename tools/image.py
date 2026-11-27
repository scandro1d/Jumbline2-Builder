"""ELF model of the guest library: memory image, symbols, relocations, PLT map."""
import struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE = 2, 21, 22, 23


class Image:
    def __init__(self, path):
        self.path = path
        self.raw = open(path, 'rb').read()
        self.elf = ELFFile(open(path, 'rb'))
        self.size = 0
        for seg in self.elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD':
                self.size = max(self.size, seg['p_vaddr'] + seg['p_memsz'])
        self.mem = bytearray((self.size + 0xfff) & ~0xfff)
        self.segments = []
        for seg in self.elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD':
                v, o, fs = seg['p_vaddr'], seg['p_offset'], seg['p_filesz']
                self.mem[v:v + fs] = self.raw[o:o + fs]
                self.segments.append((v, seg['p_memsz'], seg['p_flags']))
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        t = self.sections['.text']
        self.text_lo, self.text_hi = t['sh_addr'], t['sh_addr'] + t['sh_size']
        p = self.sections['.plt']
        self.plt_lo, self.plt_hi = p['sh_addr'], p['sh_addr'] + p['sh_size']

        # dynamic symbols
        self.dynsyms = list(self.sections['.dynsym'].iter_symbols())
        self.defined = {}      # name -> value (with thumb bit)
        self.func_syms = {}    # addr(no thumb bit) -> (name, thumb, size)
        self.obj_syms = {}
        for s in self.dynsyms:
            if not s.name or s['st_shndx'] == 'SHN_UNDEF':
                continue
            self.defined[s.name] = s['st_value']
            if s['st_info']['type'] == 'STT_FUNC':
                v = s['st_value']
                self.func_syms[v & ~1] = (s.name, bool(v & 1), s['st_size'])
            elif s['st_info']['type'] == 'STT_OBJECT':
                self.obj_syms[s['st_value']] = (s.name, s['st_size'])
        self.imports = sorted({s.name for s in self.dynsyms
                               if s.name and s['st_shndx'] == 'SHN_UNDEF'})
        self.import_index = {n: i for i, n in enumerate(self.imports)}

        # relocations
        self.relocs = []  # (offset, type, symname or None)
        for name in ('.rel.dyn', '.rel.plt'):
            sec = self.sections[name]
            symtab = self.elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                si = r['r_info_sym']
                sn = symtab.get_symbol(si).name if si else None
                self.relocs.append((r['r_offset'], r['r_info_type'], sn))

        # PLT: map each stub address to the symbol its GOT slot holds.
        got_to_sym = {o: sn for o, t, sn in self.relocs if t == R_ARM_JUMP_SLOT}
        self.plt_stub = {}  # stub addr -> symbol name
        a = self.plt_lo + 20  # PLT0 header is 5 words for this (gold) layout
        while a + 12 <= self.plt_hi:
            got = self._decode_plt_stub(a)
            if got is not None and got in got_to_sym:
                self.plt_stub[a] = got_to_sym[got]
            a += 12

    def _decode_plt_stub(self, a):
        # add ip, pc, #imm_a ; add ip, ip, #imm_b ; ldr pc, [ip, #imm_c]!
        w0, w1, w2 = struct.unpack_from('<III', self.mem, a)
        if (w0 & 0xfffff000) != 0xe28fc000 or (w1 & 0xfffff000) != 0xe28cc000 \
                or (w2 & 0xfffff000) != 0xe5bcf000:
            return None
        def imm(w):
            rot = ((w >> 8) & 0xf) * 2
            v = w & 0xff
            return ((v >> rot) | (v << (32 - rot))) & 0xffffffff
        return (a + 8 + imm(w0) + imm(w1) + (w2 & 0xfff)) & 0xffffffff

    def u32(self, a):
        return struct.unpack_from('<I', self.mem, a)[0]

    def u16(self, a):
        return struct.unpack_from('<H', self.mem, a)[0]

    def in_text(self, a):
        return self.text_lo <= a < self.text_hi

    def exidx_starts(self):
        s = self.sections['.ARM.exidx']
        base, n = s['sh_addr'], s['sh_size'] // 8
        out = []
        for i in range(n):
            ea = base + i * 8
            w = self.u32(ea)
            off = w & 0x7fffffff
            if off & 0x40000000:
                off -= 0x80000000
            out.append((ea + off) & 0xffffffff)
        return out

    def prel31(self, a):
        w = self.u32(a) & 0x7fffffff
        if w & 0x40000000:
            w -= 0x80000000
        return (a + w) & 0xffffffff

    def landing_pads(self):
        """{function start: set(landing pad addrs)} from the GCC LSDAs."""
        s = self.sections['.ARM.exidx']
        base = s['sh_addr']
        out = {}
        for i in range(s['sh_size'] // 8):
            ea = base + i * 8
            fstart = self.prel31(ea)
            w = self.u32(ea + 4)
            if w == 1 or w & 0x80000000:
                continue
            x = self.prel31(ea + 4)
            h = self.u32(x)
            if h & 0x80000000:
                continue  # compact model: no LSDA
            n = self.mem[x + 7]  # additional opcode words, high byte of word 1
            lsda = x + 8 + 4 * n
            pads = self._parse_lsda(lsda, fstart)
            if pads:
                out[fstart] = pads
        return out

    def _uleb(self, p):
        r = sh = 0
        while True:
            b = self.mem[p]; p += 1
            r |= (b & 0x7f) << sh; sh += 7
            if not b & 0x80:
                return r, p

    def _enc(self, p, enc):
        fmt = enc & 0x0f
        if fmt == 0x01:
            return self._uleb(p)
        if fmt in (0x03, 0x0b, 0x00):
            return self.u32(p), p + 4
        if fmt in (0x02, 0x0a):
            return self.u16(p), p + 2
        raise ValueError('lsda enc %#x' % enc)

    def _parse_lsda(self, p, fstart):
        lp_enc = self.mem[p]; p += 1
        lpstart = fstart
        if lp_enc != 0xff:
            lpstart, p = self._enc(p, lp_enc)
        tt_enc = self.mem[p]; p += 1
        if tt_enc != 0xff:
            _, p = self._uleb(p)
        cs_enc = self.mem[p]; p += 1
        ln, p = self._uleb(p)
        end = p + ln
        pads = set()
        while p < end:
            _, p = self._enc(p, cs_enc)
            _, p = self._enc(p, cs_enc)
            lp, p = self._enc(p, cs_enc)
            _, p = self._uleb(p)
            if lp:
                pads.add((lpstart + lp) & 0xffffffff)
        return pads

    def code_pointer_refs(self):
        """Addresses inside .text stored as data (vtables, fn pointers)."""
        out = set()
        for off, typ, sn in self.relocs:
            if typ == R_ARM_RELATIVE:
                v = self.u32(off)
            elif typ in (R_ARM_ABS32, R_ARM_GLOB_DAT) and sn in self.defined:
                v = self.defined[sn] + (self.u32(off) if typ == R_ARM_ABS32 else 0)
            else:
                continue
            if self.in_text(v & ~1):
                out.add(v)
        for name in ('.init_array', '.fini_array'):
            s = self.sections.get(name)
            if s:
                for i in range(s['sh_size'] // 4):
                    v = self.u32(s['sh_addr'] + i * 4)
                    if v not in (0, 0xffffffff):
                        out.add(v)
        return out
