/* Guest CPU state shared by generated code and the runtime. */
#pragma once
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

#if defined(__ANDROID__) || defined(__linux__)
#define RT_SETJMP(jb) _setjmp(jb)
#define RT_LONGJMP(jb, v) _longjmp(jb, v)
#else
#define RT_SETJMP(jb) setjmp(jb)
#define RT_LONGJMP(jb, v) longjmp(jb, v)
#endif

typedef struct Frame {
    struct Frame *prev;
    uint32_t fn;        /* guest address of the function owning this frame */
    uint32_t entry_sp;  /* guest sp on entry */
    jmp_buf jb;
} Frame;

typedef struct CPU {
    uint32_t r[16];
    uint32_t N, Z, C, V, Q;
    uint32_t resume_pc;
    uint32_t tls;        /* guest TLS block address */
    uint32_t pc;         /* last PCMARK (trace builds) */
    uint32_t excl_addr;  /* exclusive monitor (ldrex/strex) */
    uint64_t excl_val;
    Frame *frames;
    /* thread bookkeeping */
    uint32_t stack_lo, stack_hi;
    uint32_t errno_addr;
    uint32_t env_addr;   /* guest JNIEnv* for this thread */
    void *host_env;      /* host JNIEnv* */
    int tid;
    int depth;
    uint32_t tls_keys[128];
    /* local reference table (JNI) */
    void **lrefs;
    int nlrefs, caplrefs;
} CPU;

#define R(n) (c->r[n])

typedef void (*GFn)(CPU *);
typedef struct { uint32_t addr; GFn fn; } FuncEntry;
typedef struct { const char *name; GFn fn; } ImportEntry;
