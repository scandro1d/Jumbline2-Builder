"""Static recompiler: libJumbline2Lib.so (ARMv7 / Thumb-1) -> portable C.

Usage: python translate.py <lib.so> <outdir>

Outputs:
  outdir/gen_XX.c        translated functions
  outdir/gen_table.c     guest address -> host function table
  outdir/gen_imports.h   import thunk ids
  outdir/image.bin       pre-relocated guest image (loaded at GUEST_BASE)
  outdir/gen_layout.h    addresses of sections etc.
"""
import os
import struct
import sys

from image import Image, R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE
from cfg import discover
import armsem
from armsem import Ctx, COND, Unsupported

GUEST_BASE = 0x10000000
THUNK_BASE = 0xF0000000   # import i lives at THUNK_BASE + 8*i
DATAIMP_BASE = 0xEF000000  # data imports get 4 KiB each

DATA_IMPORTS = {'__sF', '_ctype_', '_tolower_tab_', '_toupper_tab_',
                '__stack_chk_guard', 'tzname'}

# Guest functions replaced by host implementations (name -> host fn).
OVERRIDES = {
    '__aeabi_uidiv': 'OVR_uidiv', '__aeabi_uidivmod': 'OVR_uidivmod',
    '__aeabi_idiv': 'OVR_idiv', '__aeabi_idivmod': 'OVR_idivmod',
    '__aeabi_ldivmod': 'OVR_ldivmod', '__aeabi_uldivmod': 'OVR_uldivmod',
    '__aeabi_dadd': 'OVR_dadd', '__aeabi_dsub': 'OVR_dsub', '__aeabi_drsub': 'OVR_drsub',
    '__aeabi_dmul': 'OVR_dmul', '__aeabi_ddiv': 'OVR_ddiv',
    '__aeabi_fadd': 'OVR_fadd', '__aeabi_fsub': 'OVR_fsub', '__aeabi_frsub': 'OVR_frsub',
    '__aeabi_fmul': 'OVR_fmul', '__aeabi_fdiv': 'OVR_fdiv',
    '__aeabi_i2d': 'OVR_i2d', '__aeabi_ui2d': 'OVR_ui2d', '__aeabi_l2d': 'OVR_l2d',
    '__aeabi_ul2d': 'OVR_ul2d', '__aeabi_i2f': 'OVR_i2f', '__aeabi_ui2f': 'OVR_ui2f',
    '__aeabi_l2f': 'OVR_l2f', '__aeabi_ul2f': 'OVR_ul2f',
    '__aeabi_f2d': 'OVR_f2d', '__aeabi_d2f': 'OVR_d2f',
    '__aeabi_d2iz': 'OVR_d2iz', '__aeabi_d2uiz': 'OVR_d2uiz',
    '__aeabi_f2iz': 'OVR_f2iz', '__aeabi_f2uiz': 'OVR_f2uiz',
    '__aeabi_dcmpeq': 'OVR_dcmpeq', '__aeabi_dcmplt': 'OVR_dcmplt',
    '__aeabi_dcmple': 'OVR_dcmple', '__aeabi_dcmpge': 'OVR_dcmpge',
    '__aeabi_dcmpgt': 'OVR_dcmpgt', '__aeabi_dcmpun': 'OVR_dcmpun',
    '__aeabi_fcmpeq': 'OVR_fcmpeq', '__aeabi_fcmplt': 'OVR_fcmplt',
    '__aeabi_fcmple': 'OVR_fcmple', '__aeabi_fcmpge': 'OVR_fcmpge',
    '__aeabi_fcmpgt': 'OVR_fcmpgt', '__aeabi_fcmpun': 'OVR_fcmpun',
    '__aeabi_cdcmple': 'OVR_cdcmple', '__aeabi_cdcmpeq': 'OVR_cdcmple',
    '__aeabi_cdrcmple': 'OVR_cdrcmple',
    '__aeabi_cfcmple': 'OVR_cfcmple', '__aeabi_cfcmpeq': 'OVR_cfcmple',
    '__aeabi_cfrcmple': 'OVR_cfrcmple',
}
# Unnamed guest routines replaced by address (libunwind register restore).
ADDR_OVERRIDES = {0x17a138: 'OVR_jumpto'}

# Ad removal: the ad mediator's entry points become no-ops that return 0,
# and the upsell/social buttons are laid out off-screen with inert handlers.
# AdCheckpoint is what the game calls between levels to show an interstitial;
# the fetch functions stop ad SDK and ad-config downloads.
NO_AD_OVERRIDES = {
    '_ZN4Brad12AdCheckpointEv': 'OVR_noad',
    '_ZN4Brad19FetchInterstitialAdEv': 'OVR_noad',
    '_ZN4Brad29FetchInterstitialAdAfterDelayEd': 'OVR_noad',
    '_ZN4Brad18ShowInterstitialAdEv': 'OVR_noad',
    '_ZN4Brad21InterstitialAdIsReadyEv': 'OVR_noad',
    '_ZN4Brad13FetchBannerAdEv': 'OVR_noad',
    '_ZN4Brad23FetchBannerAdAfterDelayEd': 'OVR_noad',
    '_ZN4Brad12ShowBannerAdEv': 'OVR_noad',
    '_ZN4Brad16ShowNextBannerAdEv': 'OVR_noad',
    '_ZN17BradParamsFetcher10CheckpointEv': 'OVR_noad',
    '_ZN7Android11Advertising6ShowAdEv': 'OVR_noad',
    '_ZN7Android11Advertising16ShowTapjoyOffersEv': 'OVR_noad',
    # hide the "Remove Ads" upsell link on the level-complete screen
    '_ZN8GameView16GetRemoveAdsRectEN1G4RectE': 'OVR_offscreen_rect',
    '_ZN8GameView9RemoveAdsEv': 'OVR_noad',
    # hide the home screen's Upgrade link and Facebook/Twitter buttons
    '_ZN4Menu14GetBuyFullRectEN1G4RectE': 'OVR_offscreen_rect',
    '_ZN4Menu15GetFacebookRectEN1G4RectE': 'OVR_offscreen_rect',
    '_ZN4Menu14GetTwitterRectEN1G4RectE': 'OVR_offscreen_rect',
    '_ZN4Menu7BuyFullEv': 'OVR_noad',
    '_ZN4Menu12ShowFacebookEv': 'OVR_noad',
    '_ZN4Menu11ShowTwitterEv': 'OVR_noad',
}


def fname(a):
    return 'F_%06x' % (a & ~1)


class Translator:
    def __init__(self, path, remove_ads=True):
        self.img = Image(path)
        print('discovering functions...')
        self.funcs, self.dis = discover(self.img, verbose=False)
        self.thumb_of = {a: f.thumb for a, f in self.funcs.items()}
        self.override_addr = dict(ADDR_OVERRIDES)
        ovr = dict(OVERRIDES)
        if remove_ads:
            ovr.update(NO_AD_OVERRIDES)
            missing = [n for n in NO_AD_OVERRIDES if n not in self.img.defined]
            if missing:
                print('warning: ad functions not found:', ', '.join(missing))
        for n, h in ovr.items():
            if n in self.img.defined:
                self.override_addr[self.img.defined[n] & ~1] = h
        self.setjmp_name = 'setjmp'
        self.stats = {'unsupported': 0}
        self.unsupported = []

    # ------------------------------------------------------------- targets
    def guest(self, a):
        return (a + GUEST_BASE) & 0xffffffff

    def import_addr(self, name):
        return THUNK_BASE + 8 * self.img.import_index[name]

    def call_expr(self, target):
        """C statement that calls a direct target (link addr w/ thumb bit)."""
        a = target & ~1
        img = self.img
        if img.plt_lo <= a < img.plt_hi:
            sym = img.plt_stub.get(a)
            if sym is None:
                raise Unsupported('unknown plt %x' % a)
            if sym in img.defined:
                return '%s(c);' % fname(img.defined[sym])
            return 'IMP_%s(c);' % sym
        if a not in self.funcs:
            raise Unsupported('call to unknown %x' % a)
        return '%s(c);' % fname(a)

    def is_import_call(self, target, name):
        a = target & ~1
        return self.img.plt_lo <= a < self.img.plt_hi and self.img.plt_stub.get(a) == name

    # ------------------------------------------------------------- function
    def translate_function(self, fn):
        img = self.img
        entry = fn.entry
        if entry in self.override_addr:
            return 'void %s(CPU *c) { %s(c); }\n' % (fname(entry), self.override_addr[entry])
        addrs = sorted(fn.insns)
        thumb = fn.thumb
        # resume points: landing pads + setjmp return sites
        resume = set(fn.pads)
        for a in addrs:
            ins = fn.insns[a]
            if ins.kind == 'call' and self.is_import_call(ins.target, 'setjmp'):
                resume.add(a + ins.size)
        uses_frame = bool(resume)
        # labels
        labels = set(fn.labels) | resume
        for i, a in enumerate(addrs):
            ins = fn.insns[a]
            nxt = a + ins.size
            nxt_emitted = addrs[i + 1] if i + 1 < len(addrs) else None
            if nxt in fn.insns and nxt != nxt_emitted:
                labels.add(nxt)
        if addrs and addrs[0] != entry:
            labels.add(entry)
        labels &= set(fn.insns)

        RET = 'RETURN_F();' if uses_frame else 'return;'
        out = []
        out.append('void %s(CPU *c) {' % fname(entry))
        if uses_frame:
            out.append('  FRAME_ENTER(0x%08xu);' % self.guest(entry))
            out.append('  if (FRAME_SETJMP()) {')
            out.append('    switch (c->resume_pc & ~1u) {')
            for r in sorted(resume):
                out.append('    case 0x%08xu: goto L_%x;' % (self.guest(r), r))
            out.append('    }')
            out.append('    BAD_RESUME();')
            out.append('  }')
        if addrs and addrs[0] != entry:
            out.append('  goto L_%x;' % entry)
        for i, a in enumerate(addrs):
            ins = fn.insns[a]
            if a in labels:
                out.append('L_%x:' % a)
            try:
                body, falls = self.translate_insn(fn, ins, RET, uses_frame)
            except Unsupported as e:
                self.stats['unsupported'] += 1
                self.unsupported.append((entry, a, str(e)))
                body, falls = ['TRAP_UNSUPPORTED(0x%08xu);' % self.guest(a)], False
            out.append('  PCMARK(0x%08xu); ' % self.guest(a) + ' '.join(body))
            if falls:
                nxt = a + ins.size
                nxt_emitted = addrs[i + 1] if i + 1 < len(addrs) else None
                if nxt == nxt_emitted:
                    continue
                if nxt in fn.insns:
                    out.append('  goto L_%x;' % nxt)
                elif nxt in self.funcs:
                    out.append('  %s %s(c); %s' % (self.frame_leave(uses_frame), fname(nxt), 'return;'))
                else:
                    out.append('  TRAP_FALLOFF(0x%08xu);' % self.guest(nxt))
        out.append('}')
        return '\n'.join(out) + '\n'

    def frame_leave(self, uses_frame):
        return 'FRAME_LEAVE();' if uses_frame else ''

    def tail_call(self, stmt, uses_frame):
        return '%s %s return;' % (self.frame_leave(uses_frame), stmt)

    def translate_insn(self, fn, ins, RET, uses_frame):
        """Return (list of C statements, falls_through)."""
        img = self.img
        a = ins.addr
        cx = Ctx(a, ins.thumb, GUEST_BASE)
        if ins.thumb:
            hw = img.u16(a)
            hw2 = img.u16(a + 2) if ins.size == 4 else 0
            r = armsem.decode_thumb(hw, hw2, cx)
            cond = r.get('cond')
        else:
            w = img.u32(a)
            r = armsem.decode_arm(w, cx)
            cond = (w >> 28) if (w >> 28) < 0xe else None
        k = r['kind']
        body = cx.out
        ret_addr = self.guest(a + ins.size) | (1 if ins.thumb else 0)
        stmts = []
        falls = True

        if k == 'normal':
            stmts = body
        elif k == 'b':
            t = r['target']
            if t in fn.insns and (t in fn.labels or True):
                stmts = ['goto L_%x;' % t]
            else:
                tt = t | (1 if ins.thumb else 0)
                stmts = [self.tail_call(self.call_expr(tt), uses_frame)]
            falls = cond is not None
        elif k == 'bl':
            t = r['target']
            if self.is_import_call(t, 'setjmp'):
                stmts = ['R(14) = 0x%08xu; GUEST_SETJMP(0x%08xu);' % (ret_addr, ret_addr)]
            else:
                stmts = ['R(14) = 0x%08xu; %s' % (ret_addr, self.call_expr(t))]
            if ins.kind == 'call_noreturn':
                stmts.append('TRAP_NORETURN(0x%08xu);' % self.guest(a))
                falls = cond is not None
        elif k == 'blxr':
            stmts = ['{ uint32_t _t = %s; R(14) = 0x%08xu; DISPATCH(c, _t); }' % (cx.reg(r['rm']), ret_addr)]
        elif k == 'bx':
            if r['rm'] == 14:
                stmts = [RET]
            else:
                stmts = [self.tail_call('DISPATCH(c, %s);' % cx.reg(r['rm']), uses_frame)]
            falls = cond is not None
        elif k == 'cbz':
            t = r['target']
            stmts = ['if ((R(%d) %s 0)) goto L_%x;' % (r['rn'], '!=' if r['nz'] else '==', t)]
        elif k == 'trap':
            stmts = ['TRAP_INSN(0x%08xu);' % self.guest(a)]
            falls = cond is not None
        elif k == 'pcwrite':
            # body opened a '{ uint32_t _pc ...' block
            stmts = list(body)
            if ins.kind == 'ret':
                stmts.append(RET + ' }')
            elif ins.kind == 'switch' and ins.table:
                sw = ['switch (_pc & ~1u) {']
                for t in sorted(set(ins.table)):
                    if t in fn.insns:
                        sw.append('case 0x%08xu: goto L_%x;' % (self.guest(t), t))
                sw.append('}')
                stmts += sw
                stmts.append(self.tail_call('DISPATCH(c, _pc);', uses_frame) + ' }')
            else:
                stmts.append(self.tail_call('DISPATCH(c, _pc);', uses_frame) + ' }')
            falls = cond is not None
        else:
            raise Unsupported('kind ' + k)

        if cond is not None and k != 'cbz':
            stmts = ['if (%s) {' % COND[cond]] + stmts + ['}']
        return stmts, falls

    # ------------------------------------------------------------- image
    def build_image(self):
        img = self.img
        mem = bytearray(img.mem)
        dataimp = {}
        for n in sorted(DATA_IMPORTS):
            dataimp[n] = DATAIMP_BASE + 0x1000 * len(dataimp)

        def symval(sn):
            if sn in img.defined:
                return self.guest(img.defined[sn])
            if sn in DATA_IMPORTS:
                return dataimp[sn]
            if sn in img.import_index:
                return self.import_addr(sn)
            raise KeyError(sn)

        for off, typ, sn in img.relocs:
            cur = struct.unpack_from('<I', mem, off)[0]
            if typ == R_ARM_RELATIVE:
                v = (cur + GUEST_BASE) & 0xffffffff
            elif typ == R_ARM_ABS32:
                v = (symval(sn) + cur) & 0xffffffff
            elif typ in (R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT):
                v = symval(sn)
            else:
                raise ValueError('reloc type %d' % typ)
            struct.pack_into('<I', mem, off, v)
        return bytes(mem), dataimp

    # ------------------------------------------------------------- output
    def write(self, outdir, nfiles=48):
        os.makedirs(outdir, exist_ok=True)
        entries = sorted(self.funcs)
        chunks = [entries[i::nfiles] for i in range(nfiles)]
        decl = ['#pragma once', '#include "cpu.h"']
        for a in entries:
            decl.append('void %s(CPU *c);' % fname(a))
        for h in sorted(set(self.override_addr.values())):
            decl.append('void %s(CPU *c);' % h)
        with open(os.path.join(outdir, 'gen_funcs.h'), 'w') as f:
            f.write('\n'.join(decl) + '\n')
        for i, ch in enumerate(chunks):
            with open(os.path.join(outdir, 'gen_%02d.c' % i), 'w') as f:
                f.write('#include "gen_funcs.h"\n#include "gen_imports.h"\n#include "recomp.h"\n\n')
                for a in sorted(ch):
                    f.write(self.translate_function(self.funcs[a]))
                    f.write('\n')
        # function table (guest addr incl. thumb bit cleared)
        with open(os.path.join(outdir, 'gen_table.c'), 'w') as f:
            f.write('#include "gen_funcs.h"\n#include "recomp.h"\n')
            f.write('const FuncEntry g_functab[] = {\n')
            for a in entries:
                f.write('  {0x%08xu, %s},\n' % (self.guest(a), fname(a)))
            f.write('};\nconst unsigned g_functab_count = %d;\n' % len(entries))
        # imports
        with open(os.path.join(outdir, 'gen_imports.h'), 'w') as f:
            f.write('#pragma once\n#include "cpu.h"\n')
            for n in self.img.imports:
                if n not in DATA_IMPORTS:
                    f.write('void IMP_%s(CPU *c);\n' % n)
            f.write('#define IMPORT_COUNT %d\n' % len(self.img.imports))
        with open(os.path.join(outdir, 'gen_import_table.c'), 'w') as f:
            f.write('#include "gen_imports.h"\n#include "recomp.h"\n')
            f.write('const ImportEntry g_imports[] = {\n')
            for n in self.img.imports:
                if n in DATA_IMPORTS:
                    f.write('  {"%s", 0},\n' % n)
                else:
                    f.write('  {"%s", IMP_%s},\n' % (n, n))
            f.write('};\n')
        # landing pad / resume point -> owning function (for exception resume)
        with open(os.path.join(outdir, 'gen_pads.c'), 'w') as f:
            f.write('#include "recomp.h"\n')
            rows = sorted(set((self.guest(p), self.guest(a)) for a, fn in self.funcs.items()
                              for p in fn.pads))
            f.write('const uint32_t g_pads[][2] = {\n')
            for p, a in rows:
                f.write('  {0x%08xu, 0x%08xu},\n' % (p, a))
            f.write('  {0, 0}};\nconst unsigned g_pads_count = %d;\n' % len(rows))
        image, dataimp = self.build_image()
        with open(os.path.join(outdir, 'image.bin'), 'wb') as f:
            f.write(image)
        img = self.img
        lay = ['#pragma once',
               '#define GUEST_BASE 0x%08xu' % GUEST_BASE,
               '#define THUNK_BASE 0x%08xu' % THUNK_BASE,
               '#define DATAIMP_BASE 0x%08xu' % DATAIMP_BASE,
               '#define IMAGE_SIZE 0x%xu' % len(image)]
        for n, v in dataimp.items():
            lay.append('#define DATAIMP_%s 0x%08xu' % (n, v))
        for sec in ('.ARM.exidx', '.init_array', '.fini_array', '.text', '.bss'):
            s = img.sections[sec]
            nm = sec.strip('.').replace('.', '_').upper()
            lay.append('#define SEC_%s_ADDR 0x%08xu' % (nm, self.guest(s['sh_addr'])))
            lay.append('#define SEC_%s_SIZE 0x%xu' % (nm, s['sh_size']))
        for n in ('JNI_OnLoad',):
            lay.append('#define SYM_%s 0x%08xu' % (n, self.guest(img.defined[n])))
        with open(os.path.join(outdir, 'gen_layout.h'), 'w') as f:
            f.write('\n'.join(lay) + '\n')
        # JNI exports
        with open(os.path.join(outdir, 'gen_jni_exports.txt'), 'w') as f:
            for n, v in sorted(img.defined.items()):
                if n.startswith('Java_'):
                    f.write('%s %08x\n' % (n, self.guest(v)))
        print('functions:', len(entries), 'unsupported insns:', self.stats['unsupported'])
        for u in self.unsupported[:40]:
            print('  unsupported in %x at %x: %s' % u)


if __name__ == '__main__':
    t = Translator(sys.argv[1], remove_ads='--keep-ads' not in sys.argv)
    t.write(sys.argv[2])
