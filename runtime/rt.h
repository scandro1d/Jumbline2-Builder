/* Runtime-internal declarations. */
#pragma once
#include "recomp.h"
#include "gen_imports.h"
#ifdef __ANDROID__
#include <android/log.h>
#endif

#define RET_MAGIC 0xF0FFFFF0u
#define JNI_THUNK_BASE 0xF1000000u
#define JNI_THUNK_END 0xF1001000u

void rt_log(const char *fmt, ...);
void rt_commit(uint32_t addr, uint32_t size);
void rt_init(void);
CPU *rt_cpu(void);
uint32_t rt_call(CPU *c, uint32_t fn, int n, const uint32_t *args);

uint32_t g_malloc(uint32_t n);
uint32_t g_calloc(uint32_t n);
uint32_t g_realloc(uint32_t p, uint32_t n);
void g_free(uint32_t p);
uint32_t g_usable(uint32_t p);
uint32_t g_strdup(const char *s);

void rt_libc_init_data(void);
void rt_jni_global_init(void);
void rt_jni_thread_init(CPU *c);
void rt_jni_dispatch(CPU *c, uint32_t addr);

/* argument helpers (AAPCS soft-float) */
static inline uint32_t ARGW(CPU *c, int i) { return i < 4 ? c->r[i] : LD32(c->r[13] + 4 * (i - 4)); }
static inline double W2D(uint32_t lo, uint32_t hi) {
    uint64_t u = ((uint64_t)hi << 32) | lo; double d; memcpy(&d, &u, 8); return d;
}
static inline float W2F(uint32_t w) { float f; memcpy(&f, &w, 4); return f; }
static inline uint32_t F2W(float f) { uint32_t w; memcpy(&w, &f, 4); return w; }
static inline void RET_D(CPU *c, double d) {
    uint64_t u; memcpy(&u, &d, 8); c->r[0] = (uint32_t)u; c->r[1] = (uint32_t)(u >> 32);
}
static inline void RET_64(CPU *c, uint64_t u) { c->r[0] = (uint32_t)u; c->r[1] = (uint32_t)(u >> 32); }
#define DARG01 W2D(R(0), R(1))
#define DARG23 W2D(R(2), R(3))
#define GSTR(a) ((const char *)HPTR(a))
