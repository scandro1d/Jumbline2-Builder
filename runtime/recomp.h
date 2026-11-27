/* Helpers used by generated code. */
#pragma once
#include "cpu.h"
#include "gen_layout.h"

extern uint8_t *g_mem;

static inline uint32_t LD32(uint32_t a) { uint32_t v; memcpy(&v, g_mem + a, 4); return v; }
static inline uint32_t LD16(uint32_t a) { uint16_t v; memcpy(&v, g_mem + a, 2); return v; }
static inline uint32_t LD8(uint32_t a) { return g_mem[a]; }
static inline uint32_t LDS16(uint32_t a) { int16_t v; memcpy(&v, g_mem + a, 2); return (uint32_t)(int32_t)v; }
static inline uint32_t LDS8(uint32_t a) { return (uint32_t)(int32_t)(int8_t)g_mem[a]; }
static inline void ST32(uint32_t a, uint32_t v) { memcpy(g_mem + a, &v, 4); }
static inline void ST16(uint32_t a, uint32_t v) { uint16_t h = (uint16_t)v; memcpy(g_mem + a, &h, 2); }
static inline void ST8(uint32_t a, uint32_t v) { g_mem[a] = (uint8_t)v; }
static inline void *HPTR(uint32_t a) { return a ? (void *)(g_mem + a) : 0; }

static inline uint32_t ROR32(uint32_t v, uint32_t s) { s &= 31; return s ? (v >> s) | (v << (32 - s)) : v; }
static inline uint32_t CLZ32(uint32_t v) { return v ? (uint32_t)__builtin_clz(v) : 32u; }

static inline uint32_t SH_LSL(uint32_t v, uint32_t s) { return s >= 32 ? 0 : v << s; }
static inline uint32_t SH_LSR(uint32_t v, uint32_t s) { return s >= 32 ? 0 : v >> s; }
static inline uint32_t SH_ASR(uint32_t v, uint32_t s) { return (uint32_t)((int32_t)v >> (s >= 32 ? 31 : s)); }
static inline uint32_t SH_ROR(uint32_t v, uint32_t s) { return ROR32(v, s); }

static inline uint32_t SH_LSL_C(uint32_t v, uint32_t s, uint32_t cin, uint32_t *co) {
    if (s == 0) { *co = cin; return v; }
    if (s < 32) { *co = (v >> (32 - s)) & 1; return v << s; }
    *co = s == 32 ? (v & 1) : 0; return 0;
}
static inline uint32_t SH_LSR_C(uint32_t v, uint32_t s, uint32_t cin, uint32_t *co) {
    if (s == 0) { *co = cin; return v; }
    if (s < 32) { *co = (v >> (s - 1)) & 1; return v >> s; }
    *co = s == 32 ? (v >> 31) : 0; return 0;
}
static inline uint32_t SH_ASR_C(uint32_t v, uint32_t s, uint32_t cin, uint32_t *co) {
    if (s == 0) { *co = cin; return v; }
    if (s < 32) { *co = (v >> (s - 1)) & 1; return (uint32_t)((int32_t)v >> s); }
    *co = v >> 31; return (uint32_t)((int32_t)v >> 31);
}
static inline uint32_t SH_ROR_C(uint32_t v, uint32_t s, uint32_t cin, uint32_t *co) {
    if (s == 0) { *co = cin; return v; }
    uint32_t r = ROR32(v, s & 31);
    *co = r >> 31; return r;
}

#define MEMBAR() __atomic_thread_fence(__ATOMIC_SEQ_CST)

/* Exclusive monitor emulated with compare-and-swap on the remembered value. */
static inline uint32_t LDEX(CPU *c, uint32_t a, int sz) {
    uint32_t v;
    if (sz == 4) v = __atomic_load_n((uint32_t *)(g_mem + a), __ATOMIC_SEQ_CST);
    else if (sz == 2) v = __atomic_load_n((uint16_t *)(g_mem + a), __ATOMIC_SEQ_CST);
    else v = __atomic_load_n((uint8_t *)(g_mem + a), __ATOMIC_SEQ_CST);
    c->excl_addr = a; c->excl_val = v;
    return v;
}
static inline uint32_t STEX(CPU *c, uint32_t a, uint32_t v, int sz) {
    if (c->excl_addr != a) return 1;
    c->excl_addr = 0xffffffffu;
    int ok;
    if (sz == 4) { uint32_t e = (uint32_t)c->excl_val; ok = __atomic_compare_exchange_n((uint32_t *)(g_mem + a), &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    else if (sz == 2) { uint16_t e = (uint16_t)c->excl_val; ok = __atomic_compare_exchange_n((uint16_t *)(g_mem + a), &e, (uint16_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    else { uint8_t e = (uint8_t)c->excl_val; ok = __atomic_compare_exchange_n((uint8_t *)(g_mem + a), &e, (uint8_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
    return ok ? 0 : 1;
}
static inline uint64_t LDEX64(CPU *c, uint32_t a) {
    uint64_t v = __atomic_load_n((uint64_t *)(g_mem + a), __ATOMIC_SEQ_CST);
    c->excl_addr = a; c->excl_val = v;
    return v;
}
static inline uint32_t STEX64(CPU *c, uint32_t a, uint64_t v) {
    if (c->excl_addr != a) return 1;
    c->excl_addr = 0xffffffffu;
    uint64_t e = c->excl_val;
    return __atomic_compare_exchange_n((uint64_t *)(g_mem + a), &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 0 : 1;
}

#ifdef RECOMP_TRACE
#define PCMARK(a) (c->pc = (a))
#else
#define PCMARK(a) ((void)0)
#endif

void DISPATCH(CPU *c, uint32_t target);
_Noreturn void rt_trap(CPU *c, const char *why, uint32_t addr);
#define TRAP_UNSUPPORTED(a) rt_trap(c, "unsupported instruction", a)
#define TRAP_NORETURN(a) rt_trap(c, "noreturn call returned", a)
#define TRAP_FALLOFF(a) rt_trap(c, "fell off end of function", a)
#define TRAP_INSN(a) rt_trap(c, "trap instruction", a)
#define BAD_RESUME() rt_trap(c, "bad resume target", c->resume_pc)

/* exception / setjmp frames */
#define FRAME_ENTER(fnaddr) Frame _fr; _fr.prev = c->frames; _fr.fn = (fnaddr); \
    _fr.entry_sp = R(13); c->frames = &_fr
#define FRAME_SETJMP() RT_SETJMP(_fr.jb)
#define FRAME_LEAVE() (c->frames = _fr.prev)
#define RETURN_F() do { FRAME_LEAVE(); return; } while (0)
void rt_guest_setjmp(CPU *c, Frame *f, uint32_t ret);
#define GUEST_SETJMP(ret) rt_guest_setjmp(c, &_fr, ret)
