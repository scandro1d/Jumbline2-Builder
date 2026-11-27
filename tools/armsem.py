"""ARM (A32) and Thumb-1 instruction semantics -> C statements.

Decodes raw instruction words (independent of capstone) and emits C that
operates on the CPU struct `c`:
  R(n)            guest register n (n != 15)
  c->N, c->Z, c->C, c->V   flags (0/1)
  LD8/LD16/LD32, LDS8/LDS16, ST8/ST16/ST32   guest memory
The caller (translate.py) handles control flow kinds: it passes callbacks
for branches/calls/returns."""

COND = {
    0x0: 'c->Z', 0x1: '!c->Z', 0x2: 'c->C', 0x3: '!c->C',
    0x4: 'c->N', 0x5: '!c->N', 0x6: 'c->V', 0x7: '!c->V',
    0x8: '(c->C && !c->Z)', 0x9: '(!c->C || c->Z)',
    0xa: '(c->N == c->V)', 0xb: '(c->N != c->V)',
    0xc: '(!c->Z && c->N == c->V)', 0xd: '(c->Z || c->N != c->V)',
}


class Unsupported(Exception):
    pass


def ror32(v, r):
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xffffffff if r else v


class Ctx:
    """Per-instruction emission context."""

    def __init__(self, addr, thumb, base):
        self.addr = addr          # link address
        self.thumb = thumb
        self.base = base          # guest load offset
        self.out = []

    def pc_val(self):
        return (self.addr + self.base + (4 if self.thumb else 8)) & 0xffffffff

    def reg(self, n):
        if n == 15:
            return '0x%08xu' % self.pc_val()
        return 'R(%d)' % n

    def emit(self, s):
        self.out.append(s)


# ----------------------------------------------------------------- shifter

def shift_imm(cx, rm, typ, amt, want_carry):
    """Return (expr, carry_expr or None)."""
    v = cx.reg(rm)
    if typ == 0:  # LSL
        if amt == 0:
            return v, ('c->C' if want_carry else None)
        return ('(%s << %d)' % (v, amt),
                '((%s >> %d) & 1)' % (v, 32 - amt) if want_carry else None)
    if typ == 1:  # LSR
        if amt == 0:
            return '0u', ('(%s >> 31)' % v if want_carry else None)
        return ('(%s >> %d)' % (v, amt),
                '((%s >> %d) & 1)' % (v, amt - 1) if want_carry else None)
    if typ == 2:  # ASR
        if amt == 0:
            amt = 32
        e = '(uint32_t)((int32_t)%s >> %d)' % (v, min(amt, 31))
        return e, ('((%s >> %d) & 1)' % (v, min(amt - 1, 31)) if want_carry else None)
    if typ == 3:
        if amt == 0:  # RRX
            return ('((c->C << 31) | (%s >> 1))' % v,
                    '(%s & 1)' % v if want_carry else None)
        return ('ROR32(%s, %d)' % (v, amt),
                '((%s >> %d) & 1)' % (v, amt - 1) if want_carry else None)
    raise Unsupported('shift')


def shift_reg(cx, rm, typ, rs, want_carry):
    v, s = cx.reg(rm), cx.reg(rs)
    name = ['LSL', 'LSR', 'ASR', 'ROR'][typ]
    if want_carry:
        cx.emit('{ uint32_t _sc; uint32_t _sv = SH_%s_C(%s, %s & 0xff, c->C, &_sc); ' % (name, v, s))
        return '_sv', '_sc'
    return 'SH_%s(%s, %s & 0xff)' % (name, v, s), None


# ----------------------------------------------------------------- data processing

DP_NAMES = ['and', 'eor', 'sub', 'rsb', 'add', 'adc', 'sbc', 'rsc',
            'tst', 'teq', 'cmp', 'cmn', 'orr', 'mov', 'bic', 'mvn']
LOGICAL = {0, 1, 8, 9, 12, 13, 14, 15}


def dp_core(cx, op, s, rd, a, b, carry, close=''):
    """Emit data-processing op. a: Rn expr (or None for mov/mvn), b: operand2,
    carry: shifter carry expr (for logical S ops). rd may be 15 (caller
    handles pc writes by passing rd='pc' -> result into _pc)."""
    dst = 'R(%d)' % rd if rd != 15 else '_pc'
    if op in LOGICAL:
        expr = {0: '%s & %s', 1: '%s ^ %s', 8: '%s & %s', 9: '%s ^ %s',
                12: '%s | %s', 13: '%s', 14: '%s & ~%s', 15: '~%s'}[op]
        if op == 13:
            e = '(%s)' % b
        elif op == 15:
            e = '(~(%s))' % b
        else:
            e = '(' + expr % (a, '(%s)' % b) + ')'
        if s:
            cx.emit('{ uint32_t _r = %s; ' % e)
            if carry is not None and carry != 'c->C':
                cx.emit('c->C = %s; ' % carry)
            cx.emit('c->N = _r >> 31; c->Z = _r == 0; ')
            if op not in (8, 9):
                cx.emit('%s = _r; ' % dst)
            cx.emit('}')
        else:
            if op in (8, 9):
                return
            cx.emit('%s = %s;' % (dst, e))
        cx.emit(close)
        return
    # arithmetic
    if op == 2 or op == 10:   # sub, cmp: a - b
        x, y, cin = a, '~(%s)' % b, '1'
    elif op == 3:             # rsb: b - a
        x, y, cin = '(%s)' % b, '~%s' % a, '1'
    elif op == 4 or op == 11:  # add, cmn
        x, y, cin = a, '(%s)' % b, '0'
    elif op == 5:             # adc
        x, y, cin = a, '(%s)' % b, 'c->C'
    elif op == 6:             # sbc
        x, y, cin = a, '~(%s)' % b, 'c->C'
    elif op == 7:             # rsc
        x, y, cin = '(%s)' % b, '~%s' % a, 'c->C'
    if s:
        cx.emit('{ uint32_t _x = %s, _y = %s; uint64_t _t = (uint64_t)_x + _y + %s; '
                'uint32_t _r = (uint32_t)_t; c->C = (uint32_t)(_t >> 32); '
                'c->V = ((_x ^ _r) & (_y ^ _r)) >> 31; c->N = _r >> 31; c->Z = _r == 0; '
                % (x, y, cin))
        if op not in (10, 11):
            cx.emit('%s = _r; ' % dst)
        cx.emit('}')
    else:
        if op in (10, 11):
            return
        if cin == '0':
            cx.emit('%s = %s + %s;' % (dst, x, y))
        elif cin == '1':
            cx.emit('%s = %s + %s + 1u;' % (dst, x, y))
        else:
            cx.emit('%s = %s + %s + %s;' % (dst, x, y, cin))
    cx.emit(close)


def arm_imm(w):
    rot = ((w >> 8) & 0xf) * 2
    return ror32(w & 0xff, rot), rot


# ----------------------------------------------------------------- A32 decode

def decode_arm(w, cx):
    """Emit C for one non-control-flow (or pc-writing) A32 instruction.
    Returns a dict describing control flow:
      {'kind': 'normal'} or {'kind': 'pcwrite', 'expr': ...} etc.
    Conditional wrapping is done by caller."""
    cond = w >> 28
    if cond == 0xf:
        return decode_arm_uncond(w, cx)
    op1 = (w >> 25) & 7

    if (w & 0x0ffffff0) == 0x012fff10:      # BX
        return {'kind': 'bx', 'rm': w & 0xf}
    if (w & 0x0ffffff0) == 0x012fff30:      # BLX reg
        return {'kind': 'blxr', 'rm': w & 0xf}
    if (w & 0x0fff0ff0) == 0x016f0f10:      # CLZ
        rd, rm = (w >> 12) & 0xf, w & 0xf
        cx.emit('R(%d) = CLZ32(%s);' % (rd, cx.reg(rm)))
        return {'kind': 'normal'}
    if (w & 0x0fbf0fff) == 0x010f0000:      # MRS
        rd = (w >> 12) & 0xf
        cx.emit('R(%d) = (c->N << 31) | (c->Z << 30) | (c->C << 29) | (c->V << 28) | (c->Q << 27) | 0x10;' % rd)
        return {'kind': 'normal'}
    if (w & 0x0fb0fff0) == 0x0120f000 or (w & 0x0fb0f000) == 0x0320f000:  # MSR
        if (w >> 22) & 1:
            raise Unsupported('msr spsr')
        mask = (w >> 16) & 0xf
        if w & (1 << 25):
            v = '0x%08xu' % arm_imm(w)[0]
        else:
            v = cx.reg(w & 0xf)
        if mask & 8:
            cx.emit('{ uint32_t _m = %s; c->N = _m >> 31; c->Z = (_m >> 30) & 1; c->C = (_m >> 29) & 1; c->V = (_m >> 28) & 1; c->Q = (_m >> 27) & 1; }' % v)
        return {'kind': 'normal'}
    ex = w & 0x0ff00ff0
    if (w & 0x0f900ff0) == 0x01900f90 and (w & 0xf) == 0xf:   # LDREX{,D,B,H}
        rn, rt = (w >> 16) & 0xf, (w >> 12) & 0xf
        sz = {0x01900f90: 4, 0x01b00f90: 8, 0x01d00f90: 1, 0x01f00f90: 2}[ex]
        if sz == 8:
            cx.emit('{ uint32_t _a = R(%d); uint64_t _v = LDEX64(c, _a); R(%d) = (uint32_t)_v; R(%d) = (uint32_t)(_v >> 32); }' % (rn, rt, rt + 1))
        else:
            cx.emit('R(%d) = LDEX(c, R(%d), %d);' % (rt, rn, sz))
        return {'kind': 'normal'}
    if (w & 0x0f900ff0) == 0x01800f90:      # STREX{,D,B,H}
        rn, rd, rt = (w >> 16) & 0xf, (w >> 12) & 0xf, w & 0xf
        sz = {0x01800f90: 4, 0x01a00f90: 8, 0x01c00f90: 1, 0x01e00f90: 2}[ex]
        if sz == 8:
            cx.emit('R(%d) = STEX64(c, R(%d), ((uint64_t)R(%d) << 32) | R(%d));' % (rd, rn, rt + 1, rt))
        else:
            cx.emit('R(%d) = STEX(c, R(%d), R(%d), %d);' % (rd, rn, rt, sz))
        return {'kind': 'normal'}
    if (w & 0x0ff000f0) == 0x01200070:      # BKPT
        return {'kind': 'trap'}
    if (w & 0x0f900090) == 0x01000080:      # SMLAxy / SMULxy / SMLAWy / SMULWy / SMLALxy
        return decode_halfmul(w, cx)
    if (w & 0x0f0000f0) == 0x00000090:      # multiplies
        return decode_mul(w, cx)
    if (w & 0x0fb00ff0) == 0x01000090:      # SWP/SWPB
        rn, rd, rm = (w >> 16) & 0xf, (w >> 12) & 0xf, w & 0xf
        b = (w >> 22) & 1
        if b:
            cx.emit('{ uint32_t _a = R(%d), _v = LD8(_a); ST8(_a, R(%d)); R(%d) = _v; }' % (rn, rm, rd))
        else:
            cx.emit('{ uint32_t _a = R(%d), _v = LD32(_a); ST32(_a, R(%d)); R(%d) = _v; }' % (rn, rm, rd))
        return {'kind': 'normal'}
    if (w & 0x0e000090) == 0x00000090 and (w & 0x60):  # extra load/store
        return decode_extra_ls(w, cx)
    if (w & 0x0fff0000) == 0x03200000:      # hints (nop/yield/wfe...)
        return {'kind': 'normal'}
    if op1 in (0, 1):
        if op1 == 0 and (w & 0x01900000) == 0x01000000 and not (w & 0x10 and 0):
            # opcode 10xx with S=0: misc space not handled above
            raise Unsupported('misc %08x' % w)
        return decode_dp(w, cx)
    if op1 in (2, 3):
        if op1 == 3 and (w & 0x10):
            return decode_media(w, cx)
        return decode_ls(w, cx)
    if op1 == 4:
        return decode_ldm(w, cx)
    if op1 == 5:
        off = w & 0xffffff
        if off & 0x800000:
            off -= 0x1000000
        tgt = (cx.addr + 8 + off * 4) & 0xffffffff
        return {'kind': 'bl' if (w >> 24) & 1 else 'b', 'target': tgt}
    if op1 == 6:
        return decode_cop_ls(w, cx)
    if op1 == 7:
        if (w >> 24) & 1:
            return {'kind': 'trap', 'svc': w & 0xffffff}
        # mcr/mrc/cdp
        if (w & 0x0f100f10) == 0x0e000f10 and ((w >> 8) & 0xf) == 15:
            # MCR p15 -> barriers (c7) : no-op
            return {'kind': 'normal'}
        if (w & 0x0f100f10) == 0x0e100f10 and ((w >> 8) & 0xf) == 15:
            crn, crm, op2 = (w >> 16) & 0xf, w & 0xf, (w >> 5) & 7
            rd = (w >> 12) & 0xf
            if crn == 13 and crm == 0 and op2 == 3:
                cx.emit('R(%d) = c->tls;' % rd)
                return {'kind': 'normal'}
        raise Unsupported('coproc %08x' % w)
    raise Unsupported('%08x' % w)


def decode_arm_uncond(w, cx):
    if (w & 0x0e000000) == 0x0a000000:       # BLX imm
        off = w & 0xffffff
        if off & 0x800000:
            off -= 0x1000000
        h = (w >> 24) & 1
        tgt = (cx.addr + 8 + off * 4 + h * 2) & 0xffffffff
        return {'kind': 'bl', 'target': tgt | 1}
    if w == 0xf57ff01f:                      # CLREX
        cx.emit('c->excl_addr = 0xffffffffu;')
        return {'kind': 'normal'}
    if (w & 0xfd70f000) == 0xf550f000:       # PLD
        return {'kind': 'normal'}
    if (w & 0xfffffff0) == 0xf57ff050 or (w & 0xfffffff0) == 0xf57ff040 \
            or (w & 0xfffffff0) == 0xf57ff060:  # DMB/DSB/ISB
        cx.emit('MEMBAR();')
        return {'kind': 'normal'}
    if (w & 0x0e000000) == 0x0c000000:       # LDC2/STC2
        return decode_cop_ls(w, cx)
    raise Unsupported('uncond %08x' % w)


def decode_dp(w, cx):
    op = (w >> 21) & 0xf
    s = (w >> 20) & 1
    rn, rd = (w >> 16) & 0xf, (w >> 12) & 0xf
    want_c = bool(s) and op in LOGICAL
    pre = []
    if (w >> 25) & 1:
        v, rot = arm_imm(w)
        b = '0x%08xu' % v
        carry = None
        if want_c:
            carry = 'c->C' if rot == 0 else str(v >> 31)
        close = ''
    else:
        rm, typ = w & 0xf, (w >> 5) & 3
        if (w >> 4) & 1:
            rs = (w >> 8) & 0xf
            if 15 in (rm, rs, rn):
                raise Unsupported('pc with reg shift')
            n0 = len(cx.out)
            b, carry = shift_reg(cx, rm, typ, rs, want_c)
            close = '}' if want_c else ''
        else:
            b, carry = shift_imm(cx, rm, typ, (w >> 7) & 0x1f, want_c)
            close = ''
    a = cx.reg(rn) if op not in (13, 15) else None
    if rd == 15 and op not in (8, 9, 10, 11):
        if s:
            raise Unsupported('dp pc with S')
        cx.emit('{ uint32_t _pc; ')
        dp_core(cx, op, 0, 15, a, b, None, close)
        return {'kind': 'pcwrite', 'pre_closed': True, 'src': dp_src(w)}
    dp_core(cx, op, s, rd, a, b, carry, close)
    return {'kind': 'normal'}


def dp_src(w):
    """For 'mov pc, rX' report rX, else None."""
    op = (w >> 21) & 0xf
    if op == 13 and not (w >> 25) & 1 and (w & 0xff0) == 0:
        return w & 0xf
    return None


def decode_mul(w, cx):
    op = (w >> 21) & 0xf
    s = (w >> 20) & 1
    rd, rn, rs, rm = (w >> 16) & 0xf, (w >> 12) & 0xf, (w >> 8) & 0xf, w & 0xf
    R = cx.reg
    nz = 'c->N = %s >> 31; c->Z = %s == 0;'
    if op == 0:    # MUL rd = rm*rs
        cx.emit('R(%d) = %s * %s;' % (rd, R(rm), R(rs)))
        if s:
            cx.emit(nz % ('R(%d)' % rd, 'R(%d)' % rd))
    elif op == 1:  # MLA
        cx.emit('R(%d) = %s * %s + %s;' % (rd, R(rm), R(rs), R(rn)))
        if s:
            cx.emit(nz % ('R(%d)' % rd, 'R(%d)' % rd))
    elif op == 3:  # MLS
        cx.emit('R(%d) = %s - %s * %s;' % (rd, R(rn), R(rm), R(rs)))
    elif op in (4, 5, 6, 7):  # UMULL UMLAL SMULL SMLAL ; RdHi=rd RdLo=rn
        signed = op in (6, 7)
        acc = op in (5, 7)
        if signed:
            e = '(uint64_t)((int64_t)(int32_t)%s * (int64_t)(int32_t)%s)' % (R(rm), R(rs))
        else:
            e = '((uint64_t)%s * (uint64_t)%s)' % (R(rm), R(rs))
        if acc:
            e += ' + (((uint64_t)R(%d) << 32) | R(%d))' % (rd, rn)
        cx.emit('{ uint64_t _t = %s; R(%d) = (uint32_t)_t; R(%d) = (uint32_t)(_t >> 32); ' % (e, rn, rd))
        if s:
            cx.emit('c->N = (uint32_t)(_t >> 63); c->Z = _t == 0; ')
        cx.emit('}')
    elif op == 2:  # UMAAL
        cx.emit('{ uint64_t _t = (uint64_t)%s * %s + R(%d) + R(%d); R(%d) = (uint32_t)_t; R(%d) = (uint32_t)(_t >> 32); }'
                % (R(rm), R(rs), rn, rd, rn, rd))
    else:
        raise Unsupported('mul op %d' % op)
    return {'kind': 'normal'}


def decode_halfmul(w, cx):
    op = (w >> 21) & 3
    rd, rn, rs, rm = (w >> 16) & 0xf, (w >> 12) & 0xf, (w >> 8) & 0xf, w & 0xf
    x, y = (w >> 5) & 1, (w >> 6) & 1
    def half(r, top):
        return '(int32_t)(int16_t)(%s >> %d)' % (cx.reg(r), 16 if top else 0)
    if op == 3:    # SMULxy
        cx.emit('R(%d) = (uint32_t)(%s * %s);' % (rd, half(rm, x), half(rs, y)))
    elif op == 0:  # SMLAxy
        cx.emit('{ int64_t _p = (int64_t)(%s * %s) + (int32_t)R(%d); R(%d) = (uint32_t)_p; if (_p != (int32_t)_p) c->Q = 1; }'
                % (half(rm, x), half(rs, y), rn, rd))
    elif op == 1:  # SMLAWy / SMULWy
        e = '(int32_t)(((int64_t)(int32_t)%s * %s) >> 16)' % (cx.reg(rm), half(rs, y))
        if x:  # SMULWy
            cx.emit('R(%d) = (uint32_t)%s;' % (rd, e))
        else:
            cx.emit('{ int64_t _p = (int64_t)%s + (int32_t)R(%d); R(%d) = (uint32_t)_p; if (_p != (int32_t)_p) c->Q = 1; }' % (e, rn, rd))
    else:          # SMLALxy  RdHi=rd RdLo=rn
        cx.emit('{ int64_t _t = (int64_t)(%s * %s) + (int64_t)(((uint64_t)R(%d) << 32) | R(%d)); R(%d) = (uint32_t)_t; R(%d) = (uint32_t)((uint64_t)_t >> 32); }'
                % (half(rm, x), half(rs, y), rd, rn, rn, rd))
    return {'kind': 'normal'}


def decode_media(w, cx):
    # UXTB/UXTH/SXTB/SXTH/REV etc. (ARMv6) - implement common ones
    rd, rm = (w >> 12) & 0xf, w & 0xf
    rot = ((w >> 10) & 3) * 8
    rn = (w >> 16) & 0xf
    v = 'ROR32(%s, %d)' % (cx.reg(rm), rot) if rot else cx.reg(rm)
    top = w & 0x0ff000f0
    ext = {0x06e00070: '(uint32_t)(uint8_t)(%s)', 0x06f00070: '(uint32_t)(uint16_t)(%s)',
           0x06a00070: '(uint32_t)(int32_t)(int8_t)(%s)', 0x06b00070: '(uint32_t)(int32_t)(int16_t)(%s)'}
    if top in ext:
        e = ext[top] % v
        if rn != 15:
            e = '%s + %s' % (cx.reg(rn), e)
        cx.emit('R(%d) = %s;' % (rd, e))
        return {'kind': 'normal'}
    if (w & 0x0fff0ff0) == 0x06bf0f30:
        cx.emit('R(%d) = __builtin_bswap32(%s);' % (rd, cx.reg(rm)))
        return {'kind': 'normal'}
    if (w & 0x0fff0ff0) == 0x06bf0fb0:
        cx.emit('{ uint32_t _v = %s; R(%d) = ((_v >> 8) & 0x00ff00ffu) | ((_v << 8) & 0xff00ff00u); }' % (cx.reg(rm), rd))
        return {'kind': 'normal'}
    if (w & 0x0fe00070) == 0x07e00050:  # UBFX
        lsb, wm1 = (w >> 7) & 0x1f, (w >> 16) & 0x1f
        cx.emit('R(%d) = (%s >> %d) & 0x%xu;' % (rd, cx.reg(rm), lsb, (1 << (wm1 + 1)) - 1))
        return {'kind': 'normal'}
    if (w & 0x0fe00070) == 0x07a00050:  # SBFX
        lsb, wm1 = (w >> 7) & 0x1f, (w >> 16) & 0x1f
        cx.emit('R(%d) = (uint32_t)(((int32_t)(%s << %d)) >> %d);' % (rd, cx.reg(rm), 31 - lsb - wm1, 31 - wm1))
        return {'kind': 'normal'}
    raise Unsupported('media %08x' % w)


def mem_addr_ls(cx, w, rn, off_expr, p, u, wb):
    """Return (addr_expr, writeback_stmt or '')."""
    base = cx.reg(rn)
    if rn == 15:
        base = '0x%08xu' % (cx.pc_val() & ~3 if cx.thumb else cx.pc_val())
    sign = '+' if u else '-'
    if p:
        a = '%s %s %s' % (base, sign, off_expr) if off_expr != '0u' else base
        wbs = 'R(%d) = _a;' % rn if wb else ''
        return a, wbs
    wbs = 'R(%d) = %s %s %s;' % (rn, base, sign, off_expr)
    return base, wbs


def decode_ls(w, cx):
    i, p, u, b, wbit, l = [(w >> k) & 1 for k in (25, 24, 23, 22, 21, 20)]
    rn, rd = (w >> 16) & 0xf, (w >> 12) & 0xf
    if i:
        rm, typ, amt = w & 0xf, (w >> 5) & 3, (w >> 7) & 0x1f
        off, _ = shift_imm(cx, rm, typ, amt, False)
    else:
        off = '%du' % (w & 0xfff)
    wb = (not p) or wbit
    addr, wbs = mem_addr_ls(cx, w, rn, off, p, u, wb)
    if rd == 15:
        if not l:
            raise Unsupported('str pc')
        if b:
            raise Unsupported('ldrb pc')
        cx.emit('{ uint32_t _a = %s; uint32_t _pc = LD32(_a); %s ' % (addr, wbs))
        return {'kind': 'pcwrite', 'pre_closed': True, 'ldr_base': rn, 'post': not p,
                'imm': (w & 0xfff) if not i else None, 'up': u}
    if l:
        ld = 'LD8' if b else 'LD32'
        if wb and rn == rd:
            cx.emit('{ uint32_t _a = %s; %s R(%d) = %s(_a); }' % (addr, wbs, rd, ld))
        else:
            cx.emit('{ uint32_t _a = %s; uint32_t _v = %s(_a); %s R(%d) = _v; }' % (addr, ld, wbs, rd))
    else:
        st = 'ST8' if b else 'ST32'
        val = cx.reg(rd) if rd != 15 else '0x%08xu' % ((cx.addr + cx.base + 12) & 0xffffffff)
        cx.emit('{ uint32_t _a = %s; %s(_a, %s); %s }' % (addr, st, val, wbs))
    return {'kind': 'normal'}


def decode_extra_ls(w, cx):
    p, u, imm, wbit, l = [(w >> k) & 1 for k in (24, 23, 22, 21, 20)]
    rn, rd = (w >> 16) & 0xf, (w >> 12) & 0xf
    sh = (w >> 5) & 3
    if imm:
        off = '%du' % (((w >> 4) & 0xf0) | (w & 0xf))
    else:
        off = cx.reg(w & 0xf)
    wb = (not p) or wbit
    addr, wbs = mem_addr_ls(cx, w, rn, off, p, u, wb)
    if rd == 15:
        raise Unsupported('extra ls pc')
    if l:
        ld = {1: 'LD16', 2: 'LDS8', 3: 'LDS16'}[sh]
        if wb and rn == rd:
            cx.emit('{ uint32_t _a = %s; %s R(%d) = %s(_a); }' % (addr, wbs, rd, ld))
        else:
            cx.emit('{ uint32_t _a = %s; uint32_t _v = %s(_a); %s R(%d) = _v; }' % (addr, ld, wbs, rd))
    else:
        if sh == 1:
            cx.emit('{ uint32_t _a = %s; ST16(_a, %s); %s }' % (addr, cx.reg(rd), wbs))
        elif sh == 2:  # LDRD
            if rd & 1 or rd == 14:
                raise Unsupported('ldrd odd')
            cx.emit('{ uint32_t _a = %s; uint32_t _v0 = LD32(_a), _v1 = LD32(_a + 4); %s R(%d) = _v0; R(%d) = _v1; }'
                    % (addr, wbs, rd, rd + 1))
        else:          # STRD
            if rd & 1 or rd == 14:
                raise Unsupported('strd odd')
            cx.emit('{ uint32_t _a = %s; ST32(_a, %s); ST32(_a + 4, %s); %s }'
                    % (addr, cx.reg(rd), cx.reg(rd + 1), wbs))
    return {'kind': 'normal'}


def ldm_stm(cx, rn, regs, p, u, wbit, l, thumb_style=False):
    n = len(regs)
    base = cx.reg(rn)
    if u:
        start = '%s + 4u' % base if p else base
        newb = '%s + %du' % (base, 4 * n)
    else:
        start = '%s - %du' % (base, 4 * n) if p else '%s - %du' % (base, 4 * n - 4)
        newb = '%s - %du' % (base, 4 * n)
    s = ['{ uint32_t _a = %s; ' % start]
    if l:
        pc_loaded = 15 in regs
        if pc_loaded:
            s.append('uint32_t _pc; ')
        for k, r in enumerate(regs):
            if r == 15:
                s.append('_pc = LD32(_a + %du); ' % (4 * k))
            elif r == rn:
                s.append('uint32_t _bv = LD32(_a + %du); ' % (4 * k))
            else:
                s.append('R(%d) = LD32(_a + %du); ' % (r, 4 * k))
        if wbit and rn not in regs:
            s.append('R(%d) = %s; ' % (rn, newb))
        if rn in regs:
            s.append('R(%d) = _bv; ' % rn)
        cx.emit(''.join(s))
        if pc_loaded:
            return {'kind': 'pcwrite', 'pre_closed': True, 'ldm_base': rn}
        cx.emit('}')
        return {'kind': 'normal'}
    for k, r in enumerate(regs):
        val = cx.reg(r) if r != 15 else '0x%08xu' % ((cx.addr + cx.base + (12 if not cx.thumb else 4)) & 0xffffffff)
        s.append('ST32(_a + %du, %s); ' % (4 * k, val))
    if wbit:
        s.append('R(%d) = %s; ' % (rn, newb))
    s.append('}')
    # compute newb from the original base value before stores modify? base read first.
    cx.emit(''.join(s))
    return {'kind': 'normal'}


def decode_ldm(w, cx):
    p, u, sbit, wbit, l = [(w >> k) & 1 for k in (24, 23, 22, 21, 20)]
    if sbit:
        raise Unsupported('ldm ^')
    rn = (w >> 16) & 0xf
    regs = [r for r in range(16) if w & (1 << r)]
    # snapshot base before stores if base in list (store original)
    return ldm_stm(cx, rn, regs, p, u, wbit, l)


def decode_cop_ls(w, cx):
    """LDC/STC/VLDM/VSTM: no FP/WMMX state is modelled. Apply writeback;
    stores write zeros."""
    p, u, n, wbit, l = [(w >> k) & 1 for k in (24, 23, 22, 21, 20)]
    rn = (w >> 16) & 0xf
    cp = (w >> 8) & 0xf
    imm8 = w & 0xff
    if (w & 0x0e000000) == 0x0c000000 and not p and not u and not wbit:
        raise Unsupported('mcrr/mrrc %08x' % w)
    off = imm8 * 4
    base = cx.reg(rn)
    if cp in (10, 11) and p == 0 and u == 1:
        # VLDMIA/VSTMIA (+FLDMX): imm8 words
        nbytes = off
        if not l:
            cx.emit('{ uint32_t _a = %s; for (uint32_t _i = 0; _i < %du; _i += 4) ST32(_a + _i, 0); }' % (base, nbytes))
        if wbit:
            cx.emit('R(%d) = %s + %du;' % (rn, base, nbytes))
        return {'kind': 'normal'}
    # generic LDC/STC addressing
    if p:
        a = '%s %s %du' % (base, '+' if u else '-', off)
        if not l:
            cx.emit('ST32(%s, 0); ST32(%s + 4u, 0);' % (a, a) if n else 'ST32(%s, 0);' % a)
        if wbit:
            cx.emit('R(%d) = %s;' % (rn, a))
    else:
        if not l:
            cx.emit('ST32(%s, 0); ST32(%s + 4u, 0);' % (base, base) if n else 'ST32(%s, 0);' % base)
        if wbit:
            cx.emit('R(%d) = %s %s %du;' % (rn, base, '+' if u else '-', off))
    return {'kind': 'normal'}


# ----------------------------------------------------------------- Thumb-1

def thumb_size(hw):
    return 4 if (hw >> 11) in (0x1d, 0x1e, 0x1f) else 2


def decode_thumb(hw, hw2, cx, in_it=False):
    """Thumb-1 (+ BL/BLX pair). Flag-setting follows ARMv5T (outside IT)."""
    setf = not in_it
    top5 = hw >> 11
    R = cx.reg
    if top5 in (0, 1, 2):  # LSL/LSR/ASR imm
        rd, rm, imm = hw & 7, (hw >> 3) & 7, (hw >> 6) & 0x1f
        typ = top5
        if typ == 0 and imm == 0:
            cx.emit('R(%d) = R(%d); c->N = R(%d) >> 31; c->Z = R(%d) == 0;' % (rd, rm, rd, rd))
            return {'kind': 'normal'}
        e, c = shift_imm(cx, rm, typ, imm, True)
        cx.emit('{ uint32_t _r = %s; c->C = %s; R(%d) = _r; c->N = _r >> 31; c->Z = _r == 0; }' % (e, c, rd))
        return {'kind': 'normal'}
    if top5 == 3:  # ADD/SUB reg/imm3
        rd, rn = hw & 7, (hw >> 3) & 7
        imm = (hw >> 9) & 1 and False
        v = (hw >> 6) & 7
        b = '%du' % v if (hw >> 10) & 1 else R(v)
        op = 2 if (hw >> 9) & 1 else 4
        dp_core(cx, op, 1, rd, R(rn), b, None)
        return {'kind': 'normal'}
    if top5 in (4, 5, 6, 7):  # MOV/CMP/ADD/SUB imm8
        rd, imm = (hw >> 8) & 7, hw & 0xff
        op = {4: 13, 5: 10, 6: 4, 7: 2}[top5]
        dp_core(cx, op, 1, rd, R(rd), '%du' % imm, 'c->C')
        return {'kind': 'normal'}
    if (hw >> 10) == 0x10:  # ALU
        op, rm, rd = (hw >> 6) & 0xf, (hw >> 3) & 7, hw & 7
        if op in (2, 3, 4, 7):  # LSL LSR ASR ROR by reg
            typ = {2: 0, 3: 1, 4: 2, 7: 3}[op]
            name = ['LSL', 'LSR', 'ASR', 'ROR'][typ]
            cx.emit('{ uint32_t _sc; uint32_t _r = SH_%s_C(R(%d), R(%d) & 0xff, c->C, &_sc); c->C = _sc; R(%d) = _r; c->N = _r >> 31; c->Z = _r == 0; }'
                    % (name, rd, rm, rd))
            return {'kind': 'normal'}
        if op == 13:  # MUL
            cx.emit('R(%d) = R(%d) * R(%d); c->N = R(%d) >> 31; c->Z = R(%d) == 0;' % (rd, rm, rd, rd, rd))
            return {'kind': 'normal'}
        dpop = {0: 0, 1: 1, 5: 5, 6: 6, 8: 8, 10: 10, 11: 11, 12: 12, 14: 14, 15: 15}
        if op == 9:  # NEG = RSB rd, rm, #0
            dp_core(cx, 3, 1, rd, R(rm), '0u', None)
            return {'kind': 'normal'}
        dp_core(cx, dpop[op], 1, rd, R(rd), R(rm), 'c->C')
        return {'kind': 'normal'}
    if (hw >> 10) == 0x11:  # hi reg ops / BX / BLX
        op = (hw >> 8) & 3
        rm = (hw >> 3) & 0xf
        rd = (hw & 7) | ((hw >> 4) & 8)
        if op == 3:
            if (hw >> 7) & 1:
                return {'kind': 'blxr', 'rm': rm}
            return {'kind': 'bx', 'rm': rm}
        if op == 0:  # ADD (no flags)
            if rd == 15:
                cx.emit('{ uint32_t _pc = %s + %s; ' % (R(15), R(rm)))
                return {'kind': 'pcwrite', 'pre_closed': True}
            cx.emit('R(%d) = %s + %s;' % (rd, R(rd) if rd != 15 else R(15), R(rm)))
            return {'kind': 'normal'}
        if op == 1:  # CMP
            dp_core(cx, 10, 1, rd, R(rd), R(rm), None)
            return {'kind': 'normal'}
        if op == 2:  # MOV
            if rd == 15:
                cx.emit('{ uint32_t _pc = %s; ' % R(rm))
                return {'kind': 'pcwrite', 'pre_closed': True, 'src': rm}
            cx.emit('R(%d) = %s;' % (rd, R(rm)))
            return {'kind': 'normal'}
    if top5 == 9:  # LDR literal
        rd, imm = (hw >> 8) & 7, (hw & 0xff) * 4
        a = ((cx.addr + cx.base + 4) & ~3) + imm
        cx.emit('R(%d) = LD32(0x%08xu);' % (rd, a))
        return {'kind': 'normal'}
    if (hw >> 12) == 5:  # ld/st reg offset
        op, rm, rn, rd = (hw >> 9) & 7, (hw >> 6) & 7, (hw >> 3) & 7, hw & 7
        a = 'R(%d) + R(%d)' % (rn, rm)
        if op < 3:
            st = ['ST32', 'ST16', 'ST8'][op]
            cx.emit('%s(%s, R(%d));' % (st, a, rd))
        else:
            ld = {3: 'LDS8', 4: 'LD32', 5: 'LD16', 6: 'LD8', 7: 'LDS16'}[op]
            cx.emit('R(%d) = %s(%s);' % (rd, ld, a))
        return {'kind': 'normal'}
    if (hw >> 13) == 3:  # ld/st imm5 word/byte
        b, l = (hw >> 12) & 1, (hw >> 11) & 1
        imm, rn, rd = (hw >> 6) & 0x1f, (hw >> 3) & 7, hw & 7
        off = imm if b else imm * 4
        a = 'R(%d) + %du' % (rn, off)
        if l:
            cx.emit('R(%d) = %s(%s);' % (rd, 'LD8' if b else 'LD32', a))
        else:
            cx.emit('%s(%s, R(%d));' % ('ST8' if b else 'ST32', a, rd))
        return {'kind': 'normal'}
    if (hw >> 12) == 8:  # ldrh/strh imm
        l, imm, rn, rd = (hw >> 11) & 1, (hw >> 6) & 0x1f, (hw >> 3) & 7, hw & 7
        a = 'R(%d) + %du' % (rn, imm * 2)
        if l:
            cx.emit('R(%d) = LD16(%s);' % (rd, a))
        else:
            cx.emit('ST16(%s, R(%d));' % (a, rd))
        return {'kind': 'normal'}
    if (hw >> 12) == 9:  # sp-relative
        l, rd, imm = (hw >> 11) & 1, (hw >> 8) & 7, (hw & 0xff) * 4
        a = 'R(13) + %du' % imm
        if l:
            cx.emit('R(%d) = LD32(%s);' % (rd, a))
        else:
            cx.emit('ST32(%s, R(%d));' % (a, rd))
        return {'kind': 'normal'}
    if (hw >> 12) == 0xa:  # ADR / ADD rd, sp, imm
        rd, imm = (hw >> 8) & 7, (hw & 0xff) * 4
        if (hw >> 11) & 1:
            cx.emit('R(%d) = R(13) + %du;' % (rd, imm))
        else:
            cx.emit('R(%d) = 0x%08xu;' % (rd, (((cx.addr + cx.base + 4) & ~3) + imm) & 0xffffffff))
        return {'kind': 'normal'}
    if (hw >> 12) == 0xb:  # misc
        if (hw & 0xff00) == 0xb000:
            imm = (hw & 0x7f) * 4
            cx.emit('R(13) %s= %du;' % ('-' if hw & 0x80 else '+', imm))
            return {'kind': 'normal'}
        if (hw & 0xf600) == 0xb400:  # PUSH/POP
            l = (hw >> 11) & 1
            regs = [r for r in range(8) if hw & (1 << r)]
            if hw & 0x100:
                regs.append(15 if l else 14)
            if l:
                return ldm_stm(cx, 13, regs, 0, 1, 1, 1)
            return ldm_stm(cx, 13, regs, 1, 0, 1, 0)
        if (hw & 0xff00) == 0xbe00:
            return {'kind': 'trap'}
        if (hw & 0xffc0) in (0xb200, 0xb240, 0xb280, 0xb2c0):  # SXTH SXTB UXTH UXTB
            rd, rm = hw & 7, (hw >> 3) & 7
            f = {0xb200: '(uint32_t)(int32_t)(int16_t)', 0xb240: '(uint32_t)(int32_t)(int8_t)',
                 0xb280: '(uint32_t)(uint16_t)', 0xb2c0: '(uint32_t)(uint8_t)'}[hw & 0xffc0]
            cx.emit('R(%d) = %s(R(%d));' % (rd, f, rm))
            return {'kind': 'normal'}
        if (hw & 0xf500) == 0xb100:  # CBZ/CBNZ
            rn = hw & 7
            imm = (((hw >> 9) & 1) << 6) | (((hw >> 3) & 0x1f) << 1)
            return {'kind': 'cbz', 'nz': bool(hw & 0x800), 'rn': rn,
                    'target': cx.addr + 4 + imm}
        raise Unsupported('thumb misc %04x' % hw)
    if (hw >> 12) == 0xc:  # LDMIA/STMIA rn!
        l, rn = (hw >> 11) & 1, (hw >> 8) & 7
        regs = [r for r in range(8) if hw & (1 << r)]
        wb = 1 if not l or rn not in regs else 0
        return ldm_stm(cx, rn, regs, 0, 1, wb, l)
    if (hw >> 12) == 0xd:
        cond = (hw >> 8) & 0xf
        if cond == 0xf:
            return {'kind': 'trap', 'svc': hw & 0xff}
        if cond == 0xe:
            return {'kind': 'trap'}
        off = hw & 0xff
        if off & 0x80:
            off -= 0x100
        return {'kind': 'b', 'target': cx.addr + 4 + off * 2, 'cond': cond}
    if top5 == 0x1c:
        off = hw & 0x7ff
        if off & 0x400:
            off -= 0x800
        return {'kind': 'b', 'target': cx.addr + 4 + off * 2}
    if top5 == 0x1e:  # BL/BLX prefix + suffix
        off = hw & 0x7ff
        if off & 0x400:
            off -= 0x800
        lo = hw2 & 0x7ff
        h = hw2 >> 11
        if h == 0x1f:     # BL
            return {'kind': 'bl', 'target': ((cx.addr + 4 + (off << 12) + (lo << 1)) & 0xffffffff) | 1}
        if h == 0x1d:     # BLX -> ARM
            t = (cx.addr + 4 + (off << 12) + (lo << 1)) & ~3
            return {'kind': 'bl', 'target': t & 0xffffffff}
        raise Unsupported('thumb32 %04x %04x' % (hw, hw2))
    raise Unsupported('thumb %04x' % hw)
