/* Host implementations of the ARM EABI soft-float and division helpers. */
#include "rt.h"
#include <math.h>
#include <limits.h>

#define D(lo, hi) W2D(lo, hi)
#define F(w) W2F(w)

void OVR_uidiv(CPU *c) { R(0) = R(1) ? R(0) / R(1) : 0; }
void OVR_uidivmod(CPU *c) {
    uint32_t a = R(0), b = R(1);
    if (!b) { R(0) = 0; R(1) = a; return; }
    R(0) = a / b; R(1) = a % b;
}
void OVR_idiv(CPU *c) {
    int32_t a = (int32_t)R(0), b = (int32_t)R(1);
    if (!b) { R(0) = 0; return; }
    if (a == INT_MIN && b == -1) { R(0) = (uint32_t)INT_MIN; return; }
    R(0) = (uint32_t)(a / b);
}
void OVR_idivmod(CPU *c) {
    int32_t a = (int32_t)R(0), b = (int32_t)R(1);
    if (!b) { R(0) = 0; R(1) = (uint32_t)a; return; }
    if (a == INT_MIN && b == -1) { R(0) = (uint32_t)INT_MIN; R(1) = 0; return; }
    R(0) = (uint32_t)(a / b); R(1) = (uint32_t)(a % b);
}
void OVR_uldivmod(CPU *c) {
    uint64_t a = ((uint64_t)R(1) << 32) | R(0), b = ((uint64_t)R(3) << 32) | R(2);
    uint64_t q = b ? a / b : 0, r = b ? a % b : a;
    R(0) = (uint32_t)q; R(1) = (uint32_t)(q >> 32); R(2) = (uint32_t)r; R(3) = (uint32_t)(r >> 32);
}
void OVR_ldivmod(CPU *c) {
    int64_t a = (int64_t)(((uint64_t)R(1) << 32) | R(0)), b = (int64_t)(((uint64_t)R(3) << 32) | R(2));
    int64_t q, r;
    if (!b) { q = 0; r = a; }
    else if (a == LLONG_MIN && b == -1) { q = a; r = 0; }
    else { q = a / b; r = a % b; }
    R(0) = (uint32_t)q; R(1) = (uint32_t)((uint64_t)q >> 32); R(2) = (uint32_t)r; R(3) = (uint32_t)((uint64_t)r >> 32);
}

void OVR_dadd(CPU *c) { RET_D(c, D(R(0), R(1)) + D(R(2), R(3))); }
void OVR_dsub(CPU *c) { RET_D(c, D(R(0), R(1)) - D(R(2), R(3))); }
void OVR_drsub(CPU *c) { RET_D(c, D(R(2), R(3)) - D(R(0), R(1))); }
void OVR_dmul(CPU *c) { RET_D(c, D(R(0), R(1)) * D(R(2), R(3))); }
void OVR_ddiv(CPU *c) { RET_D(c, D(R(0), R(1)) / D(R(2), R(3))); }
void OVR_fadd(CPU *c) { R(0) = F2W(F(R(0)) + F(R(1))); }
void OVR_fsub(CPU *c) { R(0) = F2W(F(R(0)) - F(R(1))); }
void OVR_frsub(CPU *c) { R(0) = F2W(F(R(1)) - F(R(0))); }
void OVR_fmul(CPU *c) { R(0) = F2W(F(R(0)) * F(R(1))); }
void OVR_fdiv(CPU *c) { R(0) = F2W(F(R(0)) / F(R(1))); }

void OVR_i2d(CPU *c) { RET_D(c, (double)(int32_t)R(0)); }
void OVR_ui2d(CPU *c) { RET_D(c, (double)R(0)); }
void OVR_l2d(CPU *c) { RET_D(c, (double)(int64_t)(((uint64_t)R(1) << 32) | R(0))); }
void OVR_ul2d(CPU *c) { RET_D(c, (double)(((uint64_t)R(1) << 32) | R(0))); }
void OVR_i2f(CPU *c) { R(0) = F2W((float)(int32_t)R(0)); }
void OVR_ui2f(CPU *c) { R(0) = F2W((float)R(0)); }
void OVR_l2f(CPU *c) { R(0) = F2W((float)(int64_t)(((uint64_t)R(1) << 32) | R(0))); }
void OVR_ul2f(CPU *c) { R(0) = F2W((float)(((uint64_t)R(1) << 32) | R(0))); }
void OVR_f2d(CPU *c) { RET_D(c, (double)F(R(0))); }
void OVR_d2f(CPU *c) { R(0) = F2W((float)D(R(0), R(1))); }

static int32_t sat_i32(double d) {
    if (d != d) return 0;
    if (d >= 2147483647.0) return INT_MAX;
    if (d <= -2147483648.0) return INT_MIN;
    return (int32_t)d;
}
static uint32_t sat_u32(double d) {
    if (d != d || d <= 0) return 0;
    if (d >= 4294967295.0) return UINT_MAX;
    return (uint32_t)d;
}
void OVR_d2iz(CPU *c) { R(0) = (uint32_t)sat_i32(D(R(0), R(1))); }
void OVR_d2uiz(CPU *c) { R(0) = sat_u32(D(R(0), R(1))); }
void OVR_f2iz(CPU *c) { R(0) = (uint32_t)sat_i32(F(R(0))); }
void OVR_f2uiz(CPU *c) { R(0) = sat_u32(F(R(0))); }

#define DCMP(name, expr) void OVR_##name(CPU *c) { double a = D(R(0), R(1)), b = D(R(2), R(3)); R(0) = (expr) ? 1 : 0; }
DCMP(dcmpeq, a == b)
DCMP(dcmplt, a < b)
DCMP(dcmple, a <= b)
DCMP(dcmpge, a >= b)
DCMP(dcmpgt, a > b)
DCMP(dcmpun, a != a || b != b)
#define FCMP(name, expr) void OVR_##name(CPU *c) { float a = F(R(0)), b = F(R(1)); R(0) = (expr) ? 1 : 0; }
FCMP(fcmpeq, a == b)
FCMP(fcmplt, a < b)
FCMP(fcmple, a <= b)
FCMP(fcmpge, a >= b)
FCMP(fcmpgt, a > b)
FCMP(fcmpun, a != a || b != b)

/* flag-returning compares: preserve all core registers */
static void set_cmp_flags(CPU *c, double a, double b) {
    if (a < b) { c->N = 1; c->Z = 0; c->C = 0; c->V = 0; }
    else if (a == b) { c->N = 0; c->Z = 1; c->C = 1; c->V = 0; }
    else { c->N = 0; c->Z = 0; c->C = 1; c->V = 0; } /* greater or unordered */
}
void OVR_cdcmple(CPU *c) { set_cmp_flags(c, D(R(0), R(1)), D(R(2), R(3))); }
void OVR_cdrcmple(CPU *c) { set_cmp_flags(c, D(R(2), R(3)), D(R(0), R(1))); }
void OVR_cfcmple(CPU *c) { set_cmp_flags(c, F(R(0)), F(R(1))); }
void OVR_cfrcmple(CPU *c) { set_cmp_flags(c, F(R(1)), F(R(0))); }
