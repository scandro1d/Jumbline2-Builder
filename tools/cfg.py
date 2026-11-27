"""Function discovery by recursive descent over ARM / Thumb code.

Produces Function objects: entry, mode, the set of instruction addresses that
belong to it, intra-function branch targets (labels), and switch tables."""
import collections
from capstone import (Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB,
                      CS_OP_REG, CS_OP_IMM, CS_OP_MEM)
from capstone import arm as A

ARM_PC, ARM_LR, ARM_SP = A.ARM_REG_PC, A.ARM_REG_LR, A.ARM_REG_SP
AL = A.ARM_CC_AL


def mk(mode):
    md = Cs(CS_ARCH_ARM, mode)
    md.detail = True
    return md


MD = {False: mk(CS_MODE_ARM), True: mk(CS_MODE_THUMB)}


class Insn:
    __slots__ = ('addr', 'size', 'thumb', 'cs', 'kind', 'target', 'cond',
                 'table')

    def __init__(self, cs, thumb):
        self.addr, self.size, self.thumb, self.cs = cs.address, cs.size, thumb, cs
        self.cond = cs.cc
        self.kind = 'normal'
        self.target = None
        self.table = None


def writes_pc(cs):
    regs_w = cs.regs_access()[1]
    return ARM_PC in regs_w


def classify(ins, img):
    """Set ins.kind: normal | branch | call | ret | ijump | icall | switch | trap"""
    cs = ins.cs
    m = cs.mnemonic.split('.')[0]
    ops = cs.operands
    base = m[:-2] if len(m) > 2 and m[-2:] in COND_SUFFIX else m
    if cs.id in (A.ARM_INS_B,) or base == 'b':
        ins.kind, ins.target = 'branch', ops[0].imm & 0xffffffff
    elif cs.id in (A.ARM_INS_CBZ, A.ARM_INS_CBNZ):
        ins.kind, ins.target = 'branch', ops[1].imm & 0xffffffff
    elif cs.id == A.ARM_INS_BL:
        ins.kind, ins.target = 'call', ops[0].imm & 0xffffffff
        ins.target |= 1 if ins.thumb else 0
    elif cs.id == A.ARM_INS_BLX:
        if ops[0].type == CS_OP_IMM:
            # switches mode
            ins.kind = 'call'
            ins.target = (ops[0].imm & 0xffffffff) | (0 if ins.thumb else 1)
        else:
            ins.kind = 'icall'
    elif cs.id == A.ARM_INS_BX:
        ins.kind = 'ret' if ops[0].reg == ARM_LR else 'ijump'
    elif cs.id in (A.ARM_INS_TBB, A.ARM_INS_TBH):
        ins.kind = 'switch'
    elif cs.id in (A.ARM_INS_POP,) and any(o.type == CS_OP_REG and o.reg == ARM_PC for o in ops):
        ins.kind = 'ret'
    elif cs.id in (A.ARM_INS_LDM, A.ARM_INS_LDMIB, A.ARM_INS_LDMDA, A.ARM_INS_LDMDB) \
            and any(o.type == CS_OP_REG and o.reg == ARM_PC for o in ops[1:]):
        ins.kind = 'ret' if ops[0].reg == ARM_SP else 'ijump'
    elif cs.id == A.ARM_INS_LDR and ops[0].reg == ARM_PC:
        mem = ops[1].mem
        if mem.base == ARM_SP:
            ins.kind = 'ret'
        elif mem.base == ARM_PC and mem.index != 0:
            ins.kind = 'switch'  # ldrls pc, [pc, rX, lsl #2]
        else:
            ins.kind = 'ijump'
    elif cs.id in (A.ARM_INS_MOV,) and ops[0].reg == ARM_PC:
        ins.kind = 'ret' if ops[1].type == CS_OP_REG and ops[1].reg == ARM_LR else 'ijump'
    elif cs.id == A.ARM_INS_ADD and ops[0].reg == ARM_PC:
        if len(ops) == 3 and ops[1].type == CS_OP_REG and ops[1].reg == ARM_PC:
            ins.kind = 'switch'  # addls pc, pc, rX, lsl #2 ; b-table
        else:
            ins.kind = 'ijump'
    elif cs.id in (A.ARM_INS_UDF, A.ARM_INS_BKPT) or (cs.id == A.ARM_INS_SVC):
        ins.kind = 'trap'
    elif writes_pc(cs):
        ins.kind = 'ijump'


COND_SUFFIX = {'eq', 'ne', 'hs', 'lo', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc', 'hi',
               'ls', 'ge', 'lt', 'gt', 'le'}


class Function:
    def __init__(self, entry, thumb):
        self.entry, self.thumb = entry, thumb
        self.insns = {}          # addr -> Insn
        self.labels = set()      # intra-function branch targets
        self.calls = set()       # direct call targets (with thumb bit)
        self.tails = set()       # direct branch targets outside the function
        self.problems = []


class Disassembler:
    def __init__(self, img, known_entries):
        self.img = img
        self.known = dict(known_entries)   # addr(no bit) -> thumb
        self.cache = {}

    def decode(self, addr, thumb):
        key = (addr, thumb)
        if key in self.cache:
            return self.cache[key]
        img = self.img
        n = 4
        code = bytes(img.mem[addr:addr + n])
        res = None
        for cs in MD[thumb].disasm(code, addr, 1):
            res = Insn(cs, thumb)
            classify(res, img)
        self.cache[key] = res
        return res

    def decode_block_it(self, addr, thumb):
        """Thumb IT blocks need context: decode from the IT forward."""
        return self.decode(addr, thumb)

    def explore(self, entry, thumb, stop_at, noreturn=frozenset(), pads=()):
        """Recursive descent from entry. stop_at: set of other function
        entries; reaching one by fallthrough/branch ends this function.
        noreturn: call targets (no thumb bit) after which flow stops.
        pads: exception landing pads that belong to this function."""
        img = self.img
        fn = Function(entry, thumb)
        fn.pads = set(pads)
        work = [entry] + sorted(pads)
        fn.labels |= fn.pads
        seen = set()
        it_state = {}  # for thumb: addr -> condition imposed by IT
        while work:
            a = work.pop()
            while True:
                if a in seen:
                    break
                if a != entry and a in stop_at:
                    fn.tails.add(a | (1 if thumb else 0))
                    break
                if not img.in_text(a) and not (img.plt_lo <= a < img.plt_hi):
                    fn.problems.append(('outside', a))
                    break
                ins = self._decode_ctx(a, thumb, fn)
                if ins is None:
                    fn.problems.append(('undecodable', a))
                    break
                seen.add(a)
                fn.insns[a] = ins
                nxt = a + ins.size
                k = ins.kind
                cond = ins.cond not in (AL, A.ARM_CC_INVALID)
                if k == 'branch':
                    t = ins.target
                    if t in stop_at and t != entry or not img.in_text(t):
                        fn.tails.add(t | (1 if thumb else 0))
                    else:
                        fn.labels.add(t)
                        work.append(t)
                    if cond:
                        a = nxt
                        continue
                    break
                if k == 'call':
                    fn.calls.add(ins.target)
                    if self.resolve(ins.target) in noreturn and not cond:
                        ins.kind = 'call_noreturn'
                        break
                    a = nxt
                    continue
                if k == 'switch':
                    tgts = ins.table or self._switch_targets(ins)
                    if tgts is None:
                        fn.problems.append(('switch?', a))
                        break
                    ins.table = tgts
                    for t in tgts:
                        fn.labels.add(t)
                        work.append(t)
                    if cond and ins.cs.id == A.ARM_INS_LDR:
                        # out-of-range falls through past the table
                        pass
                    # fallthrough: ldrls/addls default path is next insn,
                    # tbb/tbh never falls through
                    if ins.cs.id in (A.ARM_INS_TBB, A.ARM_INS_TBH):
                        break
                    if cond:
                        fn.labels.add(nxt)
                        a = nxt
                        # ldr form: default case insn is right after; table follows it
                        if ins.cs.id == A.ARM_INS_LDR:
                            seen_tbl = set(range(nxt + 4, nxt + 4 + 4 * len(tgts)))
                            del seen_tbl
                        continue
                    break
                if k == 'ijump':
                    tgts = self._pic_table(ins)
                    if tgts:
                        ins.kind = 'switch'
                        ins.table = tgts
                        for t in tgts:
                            fn.labels.add(t)
                            work.append(t)
                        if cond:
                            a = nxt
                            continue
                        break
                if k in ('ret', 'ijump', 'trap'):
                    if cond:
                        a = nxt
                        continue
                    break
                if k == 'icall':
                    a = nxt
                    continue
                a = nxt
        return fn

    def resolve(self, t):
        """Call target -> function addr, or 'name' for PLT imports."""
        a = t & ~1
        if self.img.plt_lo <= a < self.img.plt_hi:
            n = self.img.plt_stub.get(a)
            if n in self.img.defined:
                return self.img.defined[n] & ~1
            return n
        return a

    def _decode_ctx(self, a, thumb, fn):
        return self.decode(a, thumb)

    def _switch_targets(self, ins):
        img = self.img
        cs = ins.cs
        a = ins.addr
        if cs.id == A.ARM_INS_LDR:
            # ldrls pc, [pc, rX, lsl #2]; b default; .word case0 ...
            tbl = a + 8
            out = []
            # bound comes from the preceding cmp rX, #N
            n = self._bound(a, cs.operands[1].mem.index)
            if n is None:
                return None
            for i in range(n):
                out.append(img.u32(tbl + 4 * i) & ~1)
            return out
        if cs.id == A.ARM_INS_ADD:
            # addls pc, pc, rX, lsl #2 ; b default ; b case0 ; b case1 ...
            n = self._bound(a, cs.operands[2].reg)
            if n is None:
                return None
            return [a + 8 + 4 * i for i in range(n)]
        if cs.id in (A.ARM_INS_TBB, A.ARM_INS_TBH):
            mem = cs.operands[0].mem
            n = self._bound(a, mem.index, thumb=True)
            if n is None or mem.base != ARM_PC:
                return None
            tbl = a + 4
            out = []
            for i in range(n):
                off = img.mem[tbl + i] if cs.id == A.ARM_INS_TBB else img.u16(tbl + 2 * i)
                out.append(tbl + 2 * off)
            return out
        return None

    def _pic_table(self, ins):
        """lsl rI, rS, #2 ; add rT, pc, #k ; ldr rI, [rI, rT] ; add pc, rI, rT
        with a table of offsets (relative to rT) right after the add pc."""
        cs = ins.cs
        if ins.thumb or cs.id != A.ARM_INS_ADD or len(cs.operands) != 3:
            return None
        ra, rb = cs.operands[1], cs.operands[2]
        if ra.type != CS_OP_REG or rb.type != CS_OP_REG or rb.shift.type:
            return None
        a = ins.addr
        ldr = self.decode(a - 4, False)
        add = self.decode(a - 8, False)
        if ldr is None or add is None or ldr.cs.id != A.ARM_INS_LDR or add.cs.id != A.ARM_INS_ADD:
            return None
        lo = ldr.cs.operands
        if lo[0].reg not in (ra.reg, rb.reg) or lo[1].type != CS_OP_MEM:
            return None
        rt = rb.reg if lo[0].reg == ra.reg else ra.reg
        ao = add.cs.operands
        if ao[0].reg != rt or len(ao) != 3 or ao[1].reg != ARM_PC or ao[2].type != CS_OP_IMM:
            return None
        base = (add.addr + 8 + ao[2].imm) & 0xffffffff
        if base != a + 4:
            return None
        m = lo[1].mem
        ri = m.index if m.base == rt else m.base
        n = None
        lsl = self.decode(a - 12, False)
        if lsl is not None and lsl.cs.id == A.ARM_INS_LSL and lsl.cs.operands[0].reg == ri:
            n = self._bound(a - 12, lsl.cs.operands[1].reg)
        out = []
        lo_t = 1 << 32
        i = 0
        while i < 2048:
            if n is not None and i >= n:
                break
            if n is None and base + 4 * i >= lo_t:
                break
            off = self.img.u32(base + 4 * i)
            if off & 0x80000000:
                off -= 1 << 32
            t = (base + off) & 0xffffffff
            if not self.img.in_text(t) or t & 3:
                if n is None:
                    break
                return None
            out.append(t)
            lo_t = min(lo_t, t)
            i += 1
        return out or None

    def _bound(self, a, reg, thumb=False):
        """Find 'cmp reg, #N' shortly before a switch; cases are 0..N."""
        for back in range(2, 24, 2 if thumb else 4):
            p = a - back
            ins = self.decode(p, thumb)
            if ins is None:
                continue
            cs = ins.cs
            if cs.id == A.ARM_INS_CMP and cs.operands[0].type == CS_OP_REG \
                    and cs.operands[0].reg == reg and cs.operands[1].type == CS_OP_IMM:
                return cs.operands[1].imm + 1
        return None


NORETURN_NAMES = {'abort', 'exit', '_exit', '__cxa_throw', '__cxa_rethrow',
                  '_Unwind_Resume', '__stack_chk_fail', '__assert2', 'longjmp',
                  '_ZSt9terminatev', '__cxa_call_unexpected', 'png_error',
                  'png_longjmp', '__cxa_bad_cast', '__cxa_bad_typeid',
                  '__cxa_pure_virtual', '__cxa_deleted_virtual',
                  '_ZSt17__throw_bad_allocv'}


def discover(img, verbose=True):
    """Return ({entry: Function}, disassembler). Entries lack the thumb bit."""
    pads = img.landing_pads()
    noreturn = set()
    for n in NORETURN_NAMES:
        noreturn.add(img.defined[n] & ~1 if n in img.defined else n)
    while True:
        funcs, dis = _discover_once(img, noreturn, pads)
        new = set(noreturn)
        for a, fn in funcs.items():
            if fn.problems or a in new:
                continue
            returns = any(i.kind in ('ret', 'ijump') for i in fn.insns.values())
            tails = [dis.resolve(t) for t in fn.tails]
            if not returns and all(t in noreturn for t in tails):
                new.add(a)
        if verbose:
            print('noreturn set', len(noreturn), '->', len(new))
        if new == noreturn:
            return funcs, dis
        noreturn = new


def _discover_once(img, noreturn, pads):
    seeds = {}
    for a, (name, th, sz) in img.func_syms.items():
        if img.in_text(a):
            seeds[a] = th
    for v in img.code_pointer_refs():
        seeds.setdefault(v & ~1, bool(v & 1))
    exidx_only = [a for a in img.exidx_starts() if img.in_text(a) and a not in seeds]

    dis = Disassembler(img, seeds)
    funcs = {}
    guessed = set()
    pending = collections.deque(seeds.items())
    while True:
        while pending:
            a, th = pending.popleft()
            if a in funcs:
                continue
            fn = dis.explore(a, th, set(seeds) | set(funcs), noreturn,
                             pads.get(a, ()))
            if fn.problems and a in guessed:
                alt = dis.explore(a, not th, set(seeds) | set(funcs), noreturn,
                                  pads.get(a, ()))
                if not alt.problems:
                    fn = alt
                    seeds[a] = not th
            funcs[a] = fn
            for t in fn.calls | fn.tails:
                ta, tt = t & ~1, bool(t & 1)
                if img.plt_lo <= ta < img.plt_hi:
                    continue
                if ta not in funcs and ta not in seeds:
                    seeds[ta] = tt
                    pending.append((ta, tt))
        added = False
        for a in exidx_only:
            if a not in funcs and a not in seeds:
                seeds[a] = False
                guessed.add(a)
                pending.append((a, False))
                added = True
        exidx_only = []
        if not added:
            break
    return funcs, dis
