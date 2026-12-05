/* Core runtime: guest memory, image loading, dispatch, threads, heap,
 * exception/setjmp resume, traps. */
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <signal.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

uint8_t *g_mem;
extern const FuncEntry g_functab[];
extern const unsigned g_functab_count;
extern const ImportEntry g_imports[];
extern const uint32_t g_pads[][2];
extern const unsigned g_pads_count;
extern const uint8_t g_image_data[];

/* ------------------------------------------------------------------ log */
void rt_log(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
#ifdef __ANDROID__
    __android_log_vprint(ANDROID_LOG_INFO, "J2Recomp", fmt, ap);
#else
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
#endif
    va_end(ap);
}

static const char *fn_name_of(uint32_t a);

_Noreturn void rt_trap(CPU *c, const char *why, uint32_t addr) {
    rt_log("FATAL: %s at guest %08x (link %06x) pc=%08x lr=%08x sp=%08x",
           why, addr, addr - GUEST_BASE, c ? c->pc : 0, c ? R(14) : 0, c ? R(13) : 0);
    if (c) {
        for (int i = 0; i < 16; i += 4)
            rt_log("  r%-2d %08x %08x %08x %08x", i, R(i), R(i + 1), R(i + 2), R(i + 3));
        /* naive guest stack scan for return addresses */
        uint32_t sp = R(13);
        int n = 0;
        for (uint32_t p = sp; p < c->stack_hi && n < 24; p += 4) {
            uint32_t v = LD32(p) & ~1u;
            if (v >= SEC_TEXT_ADDR && v < SEC_TEXT_ADDR + SEC_TEXT_SIZE) {
                rt_log("  stack[%x] -> %06x %s", p - sp, v - GUEST_BASE, fn_name_of(v));
                n++;
            }
        }
    }
    abort();
}

/* ------------------------------------------------------------------ memory */
#define MEM_RESERVE (0x100000000ull + 0x10000ull)
static pthread_mutex_t g_commit_lock = PTHREAD_MUTEX_INITIALIZER;

void rt_commit(uint32_t addr, uint32_t size) {
    uint64_t lo = addr & ~0xfffull;
    uint64_t hi = ((uint64_t)addr + size + 0xfff) & ~0xfffull;
    if (mprotect(g_mem + lo, hi - lo, PROT_READ | PROT_WRITE) != 0) {
        rt_log("mprotect failed %08x+%x", addr, size);
        abort();
    }
}

static void mem_init(void) {
    void *p = mmap(NULL, MEM_RESERVE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) {
        rt_log("cannot reserve guest address space");
        abort();
    }
    g_mem = (uint8_t *)p;
}

/* ------------------------------------------------------------------ heap
 * Segregated free lists for small blocks, best-fit list for large ones.
 * Every block has an 8-byte header: [size][magic]. */
#define HEAP_LO 0x20000000u
#define HEAP_HI 0xC0000000u
#define HMAGIC 0x4A324850u
#define SMALL_MAX 4096u
static pthread_mutex_t g_heap_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_heap_top = HEAP_LO, g_heap_committed = HEAP_LO;
static uint32_t g_small_free[SMALL_MAX / 16 + 1];
typedef struct { uint32_t addr, size; } LBlock;
static LBlock *g_large_free;
static int g_nlarge, g_caplarge;

static uint32_t heap_bump(uint32_t sz) {
    uint32_t a = g_heap_top;
    if ((uint64_t)a + sz > HEAP_HI) {
        rt_log("guest heap exhausted");
        abort();
    }
    g_heap_top += sz;
    if (g_heap_top > g_heap_committed) {
        uint32_t need = (g_heap_top - g_heap_committed + 0xfffff) & ~0xfffffu;
        rt_commit(g_heap_committed, need);
        g_heap_committed += need;
    }
    return a;
}

uint32_t g_malloc(uint32_t n) {
    uint32_t total = (n + 8 + 15) & ~15u;
    if (total < 16) total = 16;
    pthread_mutex_lock(&g_heap_lock);
    uint32_t b = 0;
    if (total <= SMALL_MAX) {
        uint32_t k = total / 16;
        if (g_small_free[k]) {
            b = g_small_free[k];
            g_small_free[k] = LD32(b + 8);
        } else {
            b = heap_bump(total);
        }
    } else {
        total = (total + 0xfff) & ~0xfffu;
        int best = -1;
        for (int i = 0; i < g_nlarge; i++)
            if (g_large_free[i].size >= total && (best < 0 || g_large_free[i].size < g_large_free[best].size))
                best = i;
        if (best >= 0) {
            b = g_large_free[best].addr;
            uint32_t rest = g_large_free[best].size - total;
            if (rest >= 0x10000) {
                g_large_free[best].addr += total;
                g_large_free[best].size = rest;
            } else {
                total = g_large_free[best].size;
                g_large_free[best] = g_large_free[--g_nlarge];
            }
        } else {
            b = heap_bump(total);
        }
    }
    pthread_mutex_unlock(&g_heap_lock);
    ST32(b, total);
    ST32(b + 4, HMAGIC);
    return b + 8;
}

uint32_t g_usable(uint32_t p) { return LD32(p - 8) - 8; }

void g_free(uint32_t p) {
    if (!p) return;
    uint32_t b = p - 8;
    if (LD32(b + 4) != HMAGIC) {
        rt_log("g_free: bad pointer %08x", p);
        return;
    }
    uint32_t total = LD32(b);
    ST32(b + 4, 0);
    pthread_mutex_lock(&g_heap_lock);
    if (total <= SMALL_MAX) {
        uint32_t k = total / 16;
        ST32(b + 8, g_small_free[k]);
        g_small_free[k] = b;
    } else {
        /* coalesce with an adjacent free block if any */
        for (int i = 0; i < g_nlarge; i++) {
            if (g_large_free[i].addr + g_large_free[i].size == b) {
                g_large_free[i].size += total;
                goto done;
            }
            if (b + total == g_large_free[i].addr) {
                g_large_free[i].addr = b;
                g_large_free[i].size += total;
                goto done;
            }
        }
        if (g_nlarge == g_caplarge) {
            g_caplarge = g_caplarge ? g_caplarge * 2 : 64;
            g_large_free = realloc(g_large_free, sizeof(LBlock) * g_caplarge);
        }
        g_large_free[g_nlarge].addr = b;
        g_large_free[g_nlarge].size = total;
        g_nlarge++;
    }
done:
    pthread_mutex_unlock(&g_heap_lock);
}

uint32_t g_calloc(uint32_t n) {
    uint32_t p = g_malloc(n);
    memset(g_mem + p, 0, n);
    return p;
}

uint32_t g_realloc(uint32_t p, uint32_t n) {
    if (!p) return g_malloc(n);
    if (n == 0) { g_free(p); return 0; }
    uint32_t cap = g_usable(p);
    if (n <= cap) return p;
    uint32_t q = g_malloc(n);
    memcpy(g_mem + q, g_mem + p, cap);
    g_free(p);
    return q;
}

uint32_t g_strdup(const char *s) {
    if (!s) return 0;
    uint32_t n = (uint32_t)strlen(s) + 1;
    uint32_t p = g_malloc(n);
    memcpy(g_mem + p, s, n);
    return p;
}

/* ------------------------------------------------------------------ threads */
#define STACK_REGION 0xC0000000u
#define STACK_SIZE 0x100000u
#define MAX_THREADS 60
static __thread CPU *t_cpu;
static int g_nthreads;
static pthread_mutex_t g_thread_lock = PTHREAD_MUTEX_INITIALIZER;
#define TLS_REGION 0xFC000000u  /* per thread 4 KiB: errno, TLS, JNIEnv */

CPU *rt_cpu(void) {
    if (t_cpu) return t_cpu;
    pthread_mutex_lock(&g_thread_lock);
    int id = g_nthreads++;
    pthread_mutex_unlock(&g_thread_lock);
    if (id >= MAX_THREADS) {
        rt_log("too many guest threads");
        abort();
    }
    CPU *c = calloc(1, sizeof(CPU));
    c->tid = id + 1;
    c->stack_lo = STACK_REGION + id * (STACK_SIZE + 0x10000) + 0x10000; /* guard below */
    c->stack_hi = c->stack_lo + STACK_SIZE;
    rt_commit(c->stack_lo, STACK_SIZE);
    R(13) = c->stack_hi - 64;
    uint32_t t = TLS_REGION + id * 0x1000;
    rt_commit(t, 0x1000);
    c->errno_addr = t;
    c->tls = t + 0x100;
    c->env_addr = t + 0x200;
    rt_jni_thread_init(c);
    t_cpu = c;
    return c;
}

/* ------------------------------------------------------------------ dispatch */
#define KUSER_MEMBAR 0xffff0fa0u
#define KUSER_CMPXCHG 0xffff0fc0u
#define KUSER_GETTLS 0xffff0fe0u

static GFn lookup(uint32_t a) {
    unsigned lo = 0, hi = g_functab_count;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint32_t v = g_functab[mid].addr;
        if (v == a) return g_functab[mid].fn;
        if (v < a) lo = mid + 1; else hi = mid;
    }
    return 0;
}

static const char *fn_name_of(uint32_t a) {
    (void)a;
    return "";
}

#define DCACHE 4096
static struct { uint32_t a; GFn f; } g_dcache[DCACHE];

void DISPATCH(CPU *c, uint32_t t) {
    uint32_t a = t & ~1u;
    unsigned h = (a >> 2) & (DCACHE - 1);
    if (g_dcache[h].a == a && g_dcache[h].f) {
        g_dcache[h].f(c);
        return;
    }
    if (a >= THUNK_BASE && a < THUNK_BASE + 8u * IMPORT_COUNT) {
        const ImportEntry *e = &g_imports[(a - THUNK_BASE) / 8];
        if (!e->fn) rt_trap(c, "call to data import", t);
        e->fn(c);
        return;
    }
    if (a >= JNI_THUNK_BASE && a < JNI_THUNK_END) {
        rt_jni_dispatch(c, a);
        return;
    }
    if (a == KUSER_CMPXCHG) {
        uint32_t oldv = R(0), newv = R(1);
        uint32_t *p = (uint32_t *)(g_mem + R(2));
        int ok = __atomic_compare_exchange_n(p, &oldv, newv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        R(0) = ok ? 0 : 1;
        c->C = ok;
        c->Z = ok;
        return;
    }
    if (a == KUSER_MEMBAR) { MEMBAR(); return; }
    if (a == KUSER_GETTLS) { R(0) = c->tls; return; }
    if (a == RET_MAGIC) rt_trap(c, "jump to host return magic", t);
    GFn f = lookup(a);
    if (!f) rt_trap(c, "dispatch to unknown address", t);
    g_dcache[h].a = a;
    g_dcache[h].f = f;
    f(c);
}

/* Call a guest function with up to 8 word arguments. */
uint32_t rt_call(CPU *c, uint32_t fn, int n, const uint32_t *args) {
    uint32_t save[16];
    memcpy(save, c->r, sizeof(save));
    uint32_t sp = R(13) - 64;     /* keep the caller's red zone intact */
    int nstack = n > 4 ? n - 4 : 0;
    sp -= 4 * nstack;
    sp &= ~7u;
    for (int i = 0; i < n; i++) {
        if (i < 4) R(i) = args[i];
        else ST32(sp + 4 * (i - 4), args[i]);
    }
    R(13) = sp;
    R(14) = RET_MAGIC;
    c->depth++;
    DISPATCH(c, fn);
    c->depth--;
    uint32_t r0 = R(0), r1 = R(1);
    memcpy(c->r, save, sizeof(save));
    R(0) = r0;
    R(1) = r1;
    return r0;
}

/* ------------------------------------------------------------------ resume */
static uint32_t pad_owner(uint32_t pad) {
    unsigned lo = 0, hi = g_pads_count;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        uint32_t v = g_pads[mid][0];
        if (v == pad) return g_pads[mid][1];
        if (v < pad) lo = mid + 1; else hi = mid;
    }
    return 0;
}

/* libunwind's restoreCoreAndJumpTo: r0 -> {r0..r15}. */
/* Replaces the game's ad functions when ads are removed. */
void OVR_noad(CPU *c) { R(0) = 0; R(1) = 0; }
/* Rect-returning layout helper (result pointer in r0): place it far off-screen. */
void OVR_offscreen_rect(CPU *c) {
    float r[4] = { -10000.0f, -10000.0f, 0.0f, 0.0f };
    memcpy(g_mem + R(0), r, sizeof r);
}

void OVR_jumpto(CPU *c) {
    uint32_t regs = R(0);
    uint32_t v[16];
    for (int i = 0; i < 16; i++) v[i] = LD32(regs + 4 * i);
    uint32_t target = v[15] & ~1u;
    uint32_t owner = pad_owner(target);
    if (!owner) rt_trap(c, "exception resume to unknown landing pad", target);
    Frame *f = c->frames;
    while (f && !(f->fn == owner && f->entry_sp >= v[13])) f = f->prev;
    if (!f) rt_trap(c, "no host frame for landing pad", target);
    for (int i = 0; i < 15; i++) R(i) = v[i];
    c->frames = f;
    c->resume_pc = target;
    RT_LONGJMP(f->jb, 1);
}

/* bionic arm jmp_buf is 64 words; we use: [0]=magic [1..8]=r4-r11 [9]=sp
 * [10]=resume pc [11..12]=host Frame* */
#define JB_MAGIC 0x524a4d50u
void rt_guest_setjmp(CPU *c, Frame *f, uint32_t ret) {
    uint32_t b = R(0);
    ST32(b, JB_MAGIC);
    for (int i = 0; i < 8; i++) ST32(b + 4 + 4 * i, R(4 + i));
    ST32(b + 36, R(13));
    ST32(b + 40, ret);
    uint64_t fp = (uint64_t)(uintptr_t)f;
    ST32(b + 44, (uint32_t)fp);
    ST32(b + 48, (uint32_t)(fp >> 32));
    R(0) = 0;
}

void IMP_setjmp(CPU *c) { rt_trap(c, "setjmp called indirectly", R(14)); }

void IMP_longjmp(CPU *c) {
    uint32_t b = R(0), val = R(1);
    if (LD32(b) != JB_MAGIC) rt_trap(c, "longjmp: bad jmp_buf", b);
    Frame *f = (Frame *)(uintptr_t)((uint64_t)LD32(b + 44) | ((uint64_t)LD32(b + 48) << 32));
    Frame *g = c->frames;
    while (g && g != f) g = g->prev;
    if (!g) rt_trap(c, "longjmp: frame gone", b);
    for (int i = 0; i < 8; i++) R(4 + i) = LD32(b + 4 + 4 * i);
    R(13) = LD32(b + 36);
    R(0) = val ? val : 1;
    c->frames = f;
    c->resume_pc = LD32(b + 40);
    RT_LONGJMP(f->jb, 1);
}

/* ------------------------------------------------------------------ signals */
static struct sigaction g_old_segv, g_old_bus;
static void on_fault(int sig, siginfo_t *si, void *uc) {
    uint8_t *fa = (uint8_t *)si->si_addr;
    CPU *c = t_cpu;
    if (fa >= g_mem && fa < g_mem + MEM_RESERVE) {
        rt_log("guest memory fault at guest %08x (sig %d)", (uint32_t)(fa - g_mem), sig);
        if (c) rt_trap(c, "guest fault", (uint32_t)(fa - g_mem));
    }
    struct sigaction *old = sig == SIGSEGV ? &g_old_segv : &g_old_bus;
    if (old->sa_flags & SA_SIGINFO) old->sa_sigaction(sig, si, uc);
    else if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) old->sa_handler(sig);
    else { signal(sig, SIG_DFL); raise(sig); }
}

/* ------------------------------------------------------------------ init */
static int g_inited;
static pthread_mutex_t g_init_lock = PTHREAD_MUTEX_INITIALIZER;

void rt_init(void) {
    pthread_mutex_lock(&g_init_lock);
    if (g_inited) { pthread_mutex_unlock(&g_init_lock); return; }
    mem_init();
    rt_commit(GUEST_BASE, IMAGE_SIZE);
    memcpy(g_mem + GUEST_BASE, g_image_data, IMAGE_SIZE);
    rt_commit(DATAIMP_BASE, 0x10000);
    rt_libc_init_data();
    rt_jni_global_init();
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGSEGV, &sa, &g_old_segv);
    sigaction(SIGBUS, &sa, &g_old_bus);
    g_inited = 1;
    pthread_mutex_unlock(&g_init_lock);

    CPU *c = rt_cpu();
    rt_log("recomp runtime: image %u bytes at %08x, %u functions", IMAGE_SIZE, GUEST_BASE, g_functab_count);
    for (uint32_t i = 0; i < SEC_INIT_ARRAY_SIZE / 4; i++) {
        uint32_t f = LD32(SEC_INIT_ARRAY_ADDR + 4 * i);
        if (f && f != 0xffffffffu) rt_call(c, f, 0, 0);
    }
    rt_log("recomp runtime: %u constructors done", SEC_INIT_ARRAY_SIZE / 4);
}
