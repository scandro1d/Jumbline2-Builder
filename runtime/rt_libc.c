/* Host implementations of the guest's imports (bionic 32-bit ABI). */
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <sched.h>
#include <locale.h>
#include <wchar.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <zlib.h>
#include <GLES/gl.h>

typedef struct { CPU *c; int reg_mode; int idx; uint32_t ptr; } VaReader;
void va_init_regs(VaReader *v, CPU *c, int first);
void va_init_mem(VaReader *v, CPU *c, uint32_t ap);
char *rt_vformat(const char *fmt, VaReader *va);
int rt_vscan(const char *str, const char *fmt, VaReader *va);

static void set_errno(CPU *c) { ST32(c->errno_addr, (uint32_t)errno); }
#define SETERR() set_errno(c)

/* ================================================================ data */
#define BIONIC_FILE_SIZE 84
static uint32_t g_tzname_str[2];

void rt_libc_init_data(void) {
    memset(g_mem + DATAIMP_BASE, 0, 0x10000);
    /* _ctype_ : pointer to a 1+256 byte BSD flag table */
    uint32_t tab = DATAIMP__ctype_ + 16;
    ST32(DATAIMP__ctype_, tab);
    for (int ch = 0; ch < 256; ch++) {
        uint8_t f = 0;
        if (ch < 128) {
            if (isupper(ch)) f |= 0x01;
            if (islower(ch)) f |= 0x02;
            if (isdigit(ch)) f |= 0x04;
            if (isspace(ch)) f |= 0x08;
            if (ispunct(ch)) f |= 0x10;
            if (iscntrl(ch)) f |= 0x20;
            if (isxdigit(ch)) f |= 0x40;
            if (ch == ' ') f |= 0x80;
        }
        g_mem[tab + 1 + ch] = f;
    }
    /* _tolower_tab_/_toupper_tab_: pointer to 1+256 shorts */
    uint32_t lo = DATAIMP__tolower_tab_ + 16, up = DATAIMP__toupper_tab_ + 16;
    ST32(DATAIMP__tolower_tab_, lo);
    ST32(DATAIMP__toupper_tab_, up);
    ST16(lo, 0xffff);
    ST16(up, 0xffff);
    for (int ch = 0; ch < 256; ch++) {
        ST16(lo + 2 + 2 * ch, (ch < 128) ? (uint16_t)tolower(ch) : (uint16_t)ch);
        ST16(up + 2 + 2 * ch, (ch < 128) ? (uint16_t)toupper(ch) : (uint16_t)ch);
    }
    ST32(DATAIMP___stack_chk_guard, 0x5ec0c0deu ^ (uint32_t)time(NULL));
    g_tzname_str[0] = DATAIMP_tzname + 64;
    g_tzname_str[1] = DATAIMP_tzname + 128;
    strcpy((char *)g_mem + g_tzname_str[0], "UTC");
    strcpy((char *)g_mem + g_tzname_str[1], "UTC");
    ST32(DATAIMP_tzname, g_tzname_str[0]);
    ST32(DATAIMP_tzname + 4, g_tzname_str[1]);
}

/* ================================================================ memory */
void IMP___aeabi_memcpy(CPU *c) { memcpy(HPTR(R(0)), HPTR(R(1)), R(2)); }
void IMP___aeabi_memmove(CPU *c) { memmove(HPTR(R(0)), HPTR(R(1)), R(2)); }
void IMP___aeabi_memset(CPU *c) { memset(HPTR(R(0)), (int)R(2), R(1)); }
void IMP_malloc(CPU *c) { R(0) = g_malloc(R(0)); }
void IMP_calloc(CPU *c) {
    uint64_t n = (uint64_t)R(0) * R(1);
    R(0) = n > 0x7fffffff ? 0 : g_calloc((uint32_t)n);
}
void IMP_realloc(CPU *c) { R(0) = g_realloc(R(0), R(1)); }
void IMP_free(CPU *c) { g_free(R(0)); }
void IMP_memchr(CPU *c) {
    void *p = memchr(HPTR(R(0)), (int)R(1), R(2));
    R(0) = p ? (uint32_t)((uint8_t *)p - g_mem) : 0;
}
void IMP_memcmp(CPU *c) { R(0) = (uint32_t)memcmp(HPTR(R(0)), HPTR(R(1)), R(2)); }

/* ================================================================ runtime */
static char g_logbuf[64];
void IMP___android_log_print(CPU *c) {
    VaReader va;
    va_init_regs(&va, c, 3);
    char *s = rt_vformat(GSTR(R(2)), &va);
#ifdef __ANDROID__
    __android_log_write((int)R(0), R(1) ? GSTR(R(1)) : "guest", s);
#else
    rt_log("[%s] %s", R(1) ? GSTR(R(1)) : "guest", s);
#endif
    R(0) = (uint32_t)strlen(s);
    free(s);
    (void)g_logbuf;
}
void IMP___assert2(CPU *c) {
    rt_log("guest assert: %s:%d %s: %s", GSTR(R(0)), (int)R(1), GSTR(R(2)), GSTR(R(3)));
    rt_trap(c, "assert", R(14));
}
void IMP___cxa_atexit(CPU *c) { R(0) = 0; }
void IMP___cxa_finalize(CPU *c) { (void)c; }
void IMP___errno(CPU *c) { R(0) = c->errno_addr; }
void IMP___stack_chk_fail(CPU *c) { rt_trap(c, "stack protector", R(14)); }
void IMP_abort(CPU *c) { rt_trap(c, "abort()", R(14)); }
void IMP_raise(CPU *c) {
    rt_log("guest raise(%d)", (int)R(0));
    if (R(0) == SIGABRT || R(0) == SIGSEGV) rt_trap(c, "raise", R(14));
    R(0) = 0;
}
void IMP_sched_yield(CPU *c) { R(0) = (uint32_t)sched_yield(); }
void IMP_sysconf(CPU *c) { long v = sysconf((int)R(0)); R(0) = (uint32_t)(v > 0x7fffffff ? 0x7fffffff : v); }
void IMP_getenv(CPU *c) {
    const char *v = getenv(GSTR(R(0)));
    R(0) = v ? g_strdup(v) : 0;
}
static uint32_t g_locale_c;
void IMP_setlocale(CPU *c) {
    if (!g_locale_c) g_locale_c = g_strdup("C");
    R(0) = g_locale_c;
}
void IMP_lrand48(CPU *c) { R(0) = (uint32_t)lrand48(); }
void IMP_srand48(CPU *c) { srand48((long)(int32_t)R(0)); }

/* dynamic linking */
void IMP_dlopen(CPU *c) {
    rt_log("guest dlopen(%s)", R(0) ? GSTR(R(0)) : "NULL");
    R(0) = 0x1234;
}
extern const ImportEntry g_imports[];
void IMP_dlsym(CPU *c) {
    const char *n = GSTR(R(1));
    uint32_t r = 0;
    for (int i = 0; i < IMPORT_COUNT; i++)
        if (!strcmp(g_imports[i].name, n) && g_imports[i].fn) r = THUNK_BASE + 8u * i;
    rt_log("guest dlsym(%s) -> %08x", n, r);
    R(0) = r;
}
void IMP_dl_unwind_find_exidx(CPU *c) {
    uint32_t pc = R(0);
    if (pc >= GUEST_BASE && pc < GUEST_BASE + IMAGE_SIZE) {
        if (R(1)) ST32(R(1), SEC_ARM_EXIDX_SIZE / 8);
        R(0) = SEC_ARM_EXIDX_ADDR;
    } else {
        if (R(1)) ST32(R(1), 0);
        R(0) = 0;
    }
}

/* ================================================================ math */
#define M_D1(name) void IMP_##name(CPU *c) { RET_D(c, name(DARG01)); }
#define M_D2(name) void IMP_##name(CPU *c) { RET_D(c, name(DARG01, DARG23)); }
#define M_F1(name) void IMP_##name(CPU *c) { R(0) = F2W(name(W2F(R(0)))); }
#define M_F2(name) void IMP_##name(CPU *c) { R(0) = F2W(name(W2F(R(0)), W2F(R(1)))); }
M_D1(acos) M_D1(acosh) M_D1(asin) M_D1(asinh) M_D1(atan) M_D1(atanh) M_D1(cbrt)
M_D1(cos) M_D1(cosh) M_D1(erf) M_D1(erfc) M_D1(exp) M_D1(exp2) M_D1(expm1)
M_D1(floor) M_D1(lgamma) M_D1(log) M_D1(log10) M_D1(log1p) M_D1(logb)
M_D1(nearbyint) M_D1(rint) M_D1(sin) M_D1(sinh) M_D1(sqrt) M_D1(tan) M_D1(tanh) M_D1(tgamma)
M_D2(atan2) M_D2(fmod) M_D2(hypot) M_D2(nextafter) M_D2(pow) M_D2(remainder)
M_F1(ceilf) M_F1(cosf) M_F1(floorf) M_F1(roundf) M_F1(sinf) M_F1(sqrtf)
M_F2(atan2f) M_F2(fmodf) M_F2(nextafterf) M_F2(powf)
void IMP_lrint(CPU *c) { R(0) = (uint32_t)(int32_t)lrint(DARG01); }
void IMP_llrint(CPU *c) { RET_64(c, (uint64_t)llrint(DARG01)); }
void IMP_modf(CPU *c) {
    double ip;
    double f = modf(DARG01, &ip);
    uint32_t p = R(2);
    RET_D(c, f);
    if (p) { uint64_t u; memcpy(&u, &ip, 8); ST32(p, (uint32_t)u); ST32(p + 4, (uint32_t)(u >> 32)); }
}
void IMP_remquo(CPU *c) {
    int q;
    double r = remquo(DARG01, DARG23, &q);
    uint32_t p = ARGW(c, 4);
    if (p) ST32(p, (uint32_t)q);
    RET_D(c, r);
}
void IMP_scalbn(CPU *c) { RET_D(c, scalbn(DARG01, (int)R(2))); }
void IMP_scalbnl(CPU *c) { RET_D(c, scalbn(DARG01, (int)R(2))); }
void IMP___fpclassifyd(CPU *c) {
    double d = DARG01;
    int k = fpclassify(d);
    /* bionic (old) values: INFINITE 1, NAN 2, NORMAL 4, SUBNORMAL 8, ZERO 0x10 */
    R(0) = k == FP_INFINITE ? 0x01 : k == FP_NAN ? 0x02 : k == FP_NORMAL ? 0x04 : k == FP_SUBNORMAL ? 0x08 : 0x10;
}
void IMP___isfinite(CPU *c) { R(0) = isfinite(DARG01) ? 1 : 0; }
void IMP___signbit(CPU *c) { R(0) = signbit(DARG01) ? 1 : 0; }

/* ================================================================ ctype */
#define CT(name) void IMP_##name(CPU *c) { int ch = (int)R(0); R(0) = (ch >= -1 && ch < 128) ? (name(ch) ? 1 : 0) : 0; }
CT(isalnum) CT(isalpha) CT(isblank) CT(iscntrl) CT(isgraph) CT(islower) CT(isprint)
CT(ispunct) CT(isspace) CT(isupper)
void IMP_tolower(CPU *c) { int ch = (int)R(0); R(0) = (ch >= 0 && ch < 128) ? (uint32_t)tolower(ch) : (uint32_t)ch; }
void IMP_toupper(CPU *c) { int ch = (int)R(0); R(0) = (ch >= 0 && ch < 128) ? (uint32_t)toupper(ch) : (uint32_t)ch; }

/* ================================================================ strings */
static inline uint32_t GADDR(const void *p) { return p ? (uint32_t)((const uint8_t *)p - g_mem) : 0; }
void IMP_strcasecmp(CPU *c) { R(0) = (uint32_t)strcasecmp(GSTR(R(0)), GSTR(R(1))); }
void IMP_strncasecmp(CPU *c) { R(0) = (uint32_t)strncasecmp(GSTR(R(0)), GSTR(R(1)), R(2)); }
void IMP_strcmp(CPU *c) { R(0) = (uint32_t)strcmp(GSTR(R(0)), GSTR(R(1))); }
void IMP_strcpy(CPU *c) { strcpy((char *)HPTR(R(0)), GSTR(R(1))); }
void IMP_strdup(CPU *c) { R(0) = g_strdup(GSTR(R(0))); }
void IMP_strlen(CPU *c) { R(0) = (uint32_t)strlen(GSTR(R(0))); }
void IMP_strlcpy(CPU *c) {
    const char *s = GSTR(R(1));
    uint32_t n = R(2), len = (uint32_t)strlen(s);
    if (n) {
        uint32_t k = len < n - 1 ? len : n - 1;
        memcpy(HPTR(R(0)), s, k);
        g_mem[R(0) + k] = 0;
    }
    R(0) = len;
}
void IMP_strpbrk(CPU *c) { R(0) = GADDR(strpbrk(GSTR(R(0)), GSTR(R(1)))); }
void IMP_strrchr(CPU *c) { R(0) = GADDR(strrchr(GSTR(R(0)), (int)R(1))); }
void IMP_wcscmp(CPU *c) { R(0) = (uint32_t)wcscmp((const wchar_t *)HPTR(R(0)), (const wchar_t *)HPTR(R(1))); }
static uint32_t g_strerr[160];
void IMP_strerror(CPU *c) {
    int e = (int)R(0);
    if (e < 0 || e >= 160) e = 0;
    if (!g_strerr[e]) g_strerr[e] = g_strdup(strerror(e));
    R(0) = g_strerr[e];
}
static void set_end(CPU *c, uint32_t s, uint32_t endp, char *hend) {
    if (endp) ST32(endp, s + (uint32_t)(hend - (char *)HPTR(s)));
}
void IMP_strtol(CPU *c) {
    char *e; errno = 0;
    long long v = strtoll(GSTR(R(0)), &e, (int)R(2));
    if (v > 0x7fffffffLL) { v = 0x7fffffffLL; errno = ERANGE; }
    if (v < -0x80000000LL) { v = -0x80000000LL; errno = ERANGE; }
    set_end(c, R(0), R(1), e); SETERR();
    R(0) = (uint32_t)(int32_t)v;
}
void IMP_strtoul(CPU *c) {
    char *e; errno = 0;
    const char *s = GSTR(R(0));
    unsigned long long v = strtoull(s, &e, (int)R(2));
    int neg = 0;
    for (const char *p = s; *p; p++) { if (*p == '-') { neg = 1; break; } if (!isspace((unsigned char)*p)) break; }
    if (!neg && v > 0xffffffffULL) { v = 0xffffffffULL; errno = ERANGE; }
    if (neg && (unsigned long long)-(long long)v > 0xffffffffULL) { v = 0xffffffffULL; errno = ERANGE; }
    set_end(c, R(0), R(1), e); SETERR();
    R(0) = (uint32_t)v;
}
void IMP_strtoll(CPU *c) {
    char *e; errno = 0;
    long long v = strtoll(GSTR(R(0)), &e, (int)R(2));
    set_end(c, R(0), R(1), e); SETERR();
    RET_64(c, (uint64_t)v);
}
void IMP_strtoull(CPU *c) {
    char *e; errno = 0;
    unsigned long long v = strtoull(GSTR(R(0)), &e, (int)R(2));
    set_end(c, R(0), R(1), e); SETERR();
    RET_64(c, (uint64_t)v);
}
void IMP_sscanf(CPU *c) {
    VaReader va; va_init_regs(&va, c, 2);
    R(0) = (uint32_t)rt_vscan(GSTR(R(0)), GSTR(R(1)), &va);
}
void IMP_vsscanf(CPU *c) {
    VaReader va; va_init_mem(&va, c, R(2));
    R(0) = (uint32_t)rt_vscan(GSTR(R(0)), GSTR(R(1)), &va);
}
void IMP_vasprintf(CPU *c) {
    VaReader va; va_init_mem(&va, c, R(2));
    char *s = rt_vformat(GSTR(R(1)), &va);
    uint32_t g = g_strdup(s);
    ST32(R(0), g);
    R(0) = (uint32_t)strlen(s);
    free(s);
}

/* ================================================================ stdio */
/* Guest FILE* point at real bionic-layout FILE structs (84 bytes) because
 * old bionic headers inline fileno()/feof()/ferror() as field reads:
 * _flags at +12 (short), _file at +14 (short). */
#define MAX_FILES 256
static struct { uint32_t g; FILE *h; } g_files[MAX_FILES];
static pthread_mutex_t g_file_lock = PTHREAD_MUTEX_INITIALIZER;

static FILE *HFILE(uint32_t g) {
    if (g == DATAIMP___sF) return stdin;
    if (g == DATAIMP___sF + BIONIC_FILE_SIZE) return stdout;
    if (g == DATAIMP___sF + 2 * BIONIC_FILE_SIZE) return stderr;
    if (!g) return NULL;
    for (int i = 0; i < MAX_FILES; i++) if (g_files[i].g == g) return g_files[i].h;
    return NULL;
}
static void sync_file(uint32_t g, FILE *f) {
    if (!g || !f) return;
    uint32_t fl = LD16(g + 12) & ~0x60u;
    if (feof(f)) fl |= 0x20;
    if (ferror(f)) fl |= 0x40;
    ST16(g + 12, fl);
}
static uint32_t new_file(FILE *f) {
    if (!f) return 0;
    uint32_t g = g_calloc(BIONIC_FILE_SIZE);
    ST16(g + 12, 0x1c);            /* __SRD|__SWR|__SRW-ish: "in use" */
    ST16(g + 14, (uint32_t)fileno(f));
    pthread_mutex_lock(&g_file_lock);
    for (int i = 0; i < MAX_FILES; i++)
        if (!g_files[i].g) { g_files[i].g = g; g_files[i].h = f; pthread_mutex_unlock(&g_file_lock); return g; }
    pthread_mutex_unlock(&g_file_lock);
    fclose(f);
    g_free(g);
    return 0;
}
static void drop_file(uint32_t g) {
    pthread_mutex_lock(&g_file_lock);
    for (int i = 0; i < MAX_FILES; i++) if (g_files[i].g == g) { g_files[i].g = 0; g_files[i].h = 0; }
    pthread_mutex_unlock(&g_file_lock);
}
void IMP_fopen(CPU *c) {
    errno = 0;
    FILE *f = fopen(GSTR(R(0)), GSTR(R(1)));
    SETERR();
    R(0) = new_file(f);
}
void IMP_fdopen(CPU *c) { FILE *f = fdopen((int)R(0), GSTR(R(1))); SETERR(); R(0) = new_file(f); }
void IMP_fclose(CPU *c) {
    uint32_t g = R(0);
    FILE *f = HFILE(g);
    if (!f) { R(0) = (uint32_t)-1; return; }
    if (g < DATAIMP___sF || g >= DATAIMP___sF + 3 * BIONIC_FILE_SIZE) { drop_file(g); g_free(g); }
    R(0) = (uint32_t)fclose(f);
}
#define NEEDF(f, g) FILE *f = HFILE(g); if (!f) { rt_log("bad FILE* %08x", g); R(0) = (uint32_t)-1; return; }
void IMP_clearerr(CPU *c) { FILE *f = HFILE(R(0)); if (f) clearerr(f); }
void IMP_fflush(CPU *c) { R(0) = (uint32_t)fflush(R(0) ? HFILE(R(0)) : NULL); }
void IMP_fputc(CPU *c) { NEEDF(f, R(1)); R(0) = (uint32_t)fputc((int)R(0), f);  sync_file(R(1), f); }
void IMP_fputwc(CPU *c) { NEEDF(f, R(1)); R(0) = (uint32_t)fputwc((wchar_t)R(0), f);  sync_file(R(1), f); }
void IMP_getc(CPU *c) { uint32_t g = R(0); NEEDF(f, g); R(0) = (uint32_t)getc(f); sync_file(g, f); }
void IMP_ungetc(CPU *c) { NEEDF(f, R(1)); R(0) = (uint32_t)ungetc((int)R(0), f);  sync_file(R(1), f); }
void IMP_fread(CPU *c) { NEEDF(f, R(3)); R(0) = (uint32_t)fread(HPTR(R(0)), R(1), R(2), f);  sync_file(R(3), f); }
void IMP_fwrite(CPU *c) { NEEDF(f, R(3)); R(0) = (uint32_t)fwrite(HPTR(R(0)), R(1), R(2), f);  sync_file(R(3), f); }
void IMP_fseeko(CPU *c) { uint32_t g = R(0); NEEDF(f, g); R(0) = (uint32_t)fseeko(f, (off_t)(int32_t)R(1), (int)R(2)); SETERR(); sync_file(g, f); }
void IMP_ftello(CPU *c) { NEEDF(f, R(0)); R(0) = (uint32_t)(int32_t)ftello(f); }
void IMP_puts(CPU *c) { rt_log("guest puts: %s", GSTR(R(0))); R(0) = 1; }
void IMP_fprintf(CPU *c) {
    VaReader va; va_init_regs(&va, c, 2);
    char *s = rt_vformat(GSTR(R(1)), &va);
    FILE *f = HFILE(R(0));
    if (f == stdout || f == stderr) rt_log("guest: %s", s);
    else if (f) fputs(s, f);
    R(0) = (uint32_t)strlen(s);
    free(s);
}

/* ================================================================ files */
static int conv_oflags(uint32_t g) {
    int f = g & 3;
    if (g & 0100) f |= O_CREAT;
    if (g & 0200) f |= O_EXCL;
    if (g & 01000) f |= O_TRUNC;
    if (g & 02000) f |= O_APPEND;
    if (g & 04000) f |= O_NONBLOCK;
    if (g & 02000000) f |= O_CLOEXEC;
    return f;
}
void IMP_open(CPU *c) { errno = 0; R(0) = (uint32_t)open(GSTR(R(0)), conv_oflags(R(1)), (mode_t)R(2)); SETERR(); }
void IMP_close(CPU *c) { R(0) = (uint32_t)close((int)R(0)); }
void IMP_read(CPU *c) { errno = 0; R(0) = (uint32_t)(int32_t)read((int)R(0), HPTR(R(1)), R(2)); SETERR(); }
void IMP_chmod(CPU *c) { R(0) = (uint32_t)chmod(GSTR(R(0)), (mode_t)R(1)); SETERR(); }
void IMP_remove(CPU *c) { R(0) = (uint32_t)remove(GSTR(R(0))); SETERR(); }
void IMP_rename(CPU *c) { R(0) = (uint32_t)rename(GSTR(R(0)), GSTR(R(1))); SETERR(); }
void IMP_umask(CPU *c) { R(0) = (uint32_t)umask((mode_t)R(0)); }
void IMP_mkstemp(CPU *c) { R(0) = (uint32_t)mkstemp((char *)HPTR(R(0))); SETERR(); }
static void put_stat(uint32_t g, const struct stat *st) {
    memset(g_mem + g, 0, 104);
    ST32(g + 0, (uint32_t)st->st_dev); ST32(g + 4, (uint32_t)((uint64_t)st->st_dev >> 32));
    ST32(g + 12, (uint32_t)st->st_ino);
    ST32(g + 16, (uint32_t)st->st_mode);
    ST32(g + 20, (uint32_t)st->st_nlink);
    ST32(g + 24, (uint32_t)st->st_uid);
    ST32(g + 28, (uint32_t)st->st_gid);
    ST32(g + 32, (uint32_t)st->st_rdev);
    ST32(g + 48, (uint32_t)st->st_size); ST32(g + 52, (uint32_t)((uint64_t)st->st_size >> 32));
    ST32(g + 56, (uint32_t)st->st_blksize);
    ST32(g + 64, (uint32_t)st->st_blocks);
    ST32(g + 72, (uint32_t)st->st_atime);
    ST32(g + 80, (uint32_t)st->st_mtime);
    ST32(g + 88, (uint32_t)st->st_ctime);
    ST32(g + 96, (uint32_t)st->st_ino); ST32(g + 100, (uint32_t)((uint64_t)st->st_ino >> 32));
}
void IMP_stat(CPU *c) {
    struct stat st; errno = 0;
    int r = stat(GSTR(R(0)), &st);
    if (r == 0) put_stat(R(1), &st);
    SETERR();
    R(0) = (uint32_t)r;
}
void IMP_fstat(CPU *c) {
    struct stat st; errno = 0;
    int r = fstat((int)R(0), &st);
    if (r == 0) put_stat(R(1), &st);
    SETERR();
    R(0) = (uint32_t)r;
}

/* ================================================================ time */
static void put_tm(uint32_t g, const struct tm *t) {
    ST32(g + 0, (uint32_t)t->tm_sec); ST32(g + 4, (uint32_t)t->tm_min); ST32(g + 8, (uint32_t)t->tm_hour);
    ST32(g + 12, (uint32_t)t->tm_mday); ST32(g + 16, (uint32_t)t->tm_mon); ST32(g + 20, (uint32_t)t->tm_year);
    ST32(g + 24, (uint32_t)t->tm_wday); ST32(g + 28, (uint32_t)t->tm_yday); ST32(g + 32, (uint32_t)t->tm_isdst);
    ST32(g + 36, (uint32_t)t->tm_gmtoff);
    ST32(g + 40, g_tzname_str[t->tm_isdst > 0 ? 1 : 0]);
}
static void get_tm(uint32_t g, struct tm *t) {
    memset(t, 0, sizeof *t);
    t->tm_sec = (int)LD32(g); t->tm_min = (int)LD32(g + 4); t->tm_hour = (int)LD32(g + 8);
    t->tm_mday = (int)LD32(g + 12); t->tm_mon = (int)LD32(g + 16); t->tm_year = (int)LD32(g + 20);
    t->tm_wday = (int)LD32(g + 24); t->tm_yday = (int)LD32(g + 28); t->tm_isdst = (int)LD32(g + 32);
    t->tm_gmtoff = (long)(int32_t)LD32(g + 36);
}
static uint32_t g_static_tm;
static uint32_t static_tm(void) { if (!g_static_tm) g_static_tm = g_calloc(64); return g_static_tm; }
void IMP_time(CPU *c) {
    time_t t = time(NULL);
    if (R(0)) ST32(R(0), (uint32_t)t);
    R(0) = (uint32_t)t;
}
void IMP_gettimeofday(CPU *c) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    if (R(0)) { ST32(R(0), (uint32_t)tv.tv_sec); ST32(R(0) + 4, (uint32_t)tv.tv_usec); }
    if (R(1)) { ST32(R(1), 0); ST32(R(1) + 4, 0); }
    R(0) = 0;
}
void IMP_clock_gettime(CPU *c) {
    struct timespec ts;
    int r = clock_gettime((clockid_t)R(0), &ts);
    if (r == 0 && R(1)) { ST32(R(1), (uint32_t)ts.tv_sec); ST32(R(1) + 4, (uint32_t)ts.tv_nsec); }
    R(0) = (uint32_t)r;
}
void IMP_nanosleep(CPU *c) {
    struct timespec req = { (time_t)(int32_t)LD32(R(0)), (long)(int32_t)LD32(R(0) + 4) }, rem;
    int r = nanosleep(&req, &rem);
    if (r && R(1)) { ST32(R(1), (uint32_t)rem.tv_sec); ST32(R(1) + 4, (uint32_t)rem.tv_nsec); }
    R(0) = (uint32_t)r;
}
void IMP_gmtime(CPU *c) {
    time_t t = (time_t)(int32_t)LD32(R(0));
    struct tm tm;
    gmtime_r(&t, &tm);
    put_tm(static_tm(), &tm);
    R(0) = static_tm();
}
void IMP_localtime(CPU *c) {
    time_t t = (time_t)(int32_t)LD32(R(0));
    struct tm tm;
    localtime_r(&t, &tm);
    put_tm(static_tm(), &tm);
    R(0) = static_tm();
}
void IMP_localtime_r(CPU *c) {
    time_t t = (time_t)(int32_t)LD32(R(0));
    struct tm tm;
    localtime_r(&t, &tm);
    put_tm(R(1), &tm);
    R(0) = R(1);
}
void IMP_mktime(CPU *c) {
    struct tm tm;
    get_tm(R(0), &tm);
    time_t t = mktime(&tm);
    put_tm(R(0), &tm);
    R(0) = (uint32_t)t;
}
void IMP_ctime_r(CPU *c) {
    time_t t = (time_t)(int32_t)LD32(R(0));
    char buf[64];
    ctime_r(&t, buf);
    strcpy((char *)HPTR(R(1)), buf);
    R(0) = R(1);
}
void IMP_strftime(CPU *c) {
    struct tm tm;
    get_tm(R(3), &tm);
    R(0) = (uint32_t)strftime((char *)HPTR(R(0)), R(1), GSTR(R(2)), &tm);
}
void IMP_strptime(CPU *c) {
    struct tm tm;
    get_tm(R(2), &tm);
    char *e = strptime(GSTR(R(0)), GSTR(R(1)), &tm);
    put_tm(R(2), &tm);
    R(0) = e ? R(0) + (uint32_t)(e - (char *)HPTR(R(0))) : 0;
}
void IMP_tzset(CPU *c) {
    (void)c;
    tzset();
    strncpy((char *)g_mem + g_tzname_str[0], tzname[0] ? tzname[0] : "UTC", 60);
    strncpy((char *)g_mem + g_tzname_str[1], tzname[1] ? tzname[1] : "UTC", 60);
}

/* ================================================================ pthread
 * Guest sync objects are 4-byte words in guest memory; each maps lazily to
 * a host object. */
typedef struct HObj { uint32_t key; int kind; void *obj; struct HObj *next; } HObj;
#define HBUCKETS 1024
static HObj *g_hobj[HBUCKETS];
static pthread_mutex_t g_hobj_lock = PTHREAD_MUTEX_INITIALIZER;

static void *hobj_get(uint32_t key, int kind, int create_type) {
    unsigned h = (key >> 2) & (HBUCKETS - 1);
    pthread_mutex_lock(&g_hobj_lock);
    HObj *o;
    for (o = g_hobj[h]; o; o = o->next)
        if (o->key == key && o->kind == kind) break;
    if (!o) {
        o = calloc(1, sizeof *o);
        o->key = key;
        o->kind = kind;
        if (kind == 0) {
            pthread_mutex_t *m = malloc(sizeof *m);
            pthread_mutexattr_t at;
            pthread_mutexattr_init(&at);
            pthread_mutexattr_settype(&at, create_type == 1 ? PTHREAD_MUTEX_RECURSIVE :
                                      create_type == 2 ? PTHREAD_MUTEX_ERRORCHECK : PTHREAD_MUTEX_NORMAL);
            pthread_mutex_init(m, &at);
            o->obj = m;
        } else {
            pthread_cond_t *cv = malloc(sizeof *cv);
            pthread_cond_init(cv, NULL);
            o->obj = cv;
        }
        o->next = g_hobj[h];
        g_hobj[h] = o;
    }
    pthread_mutex_unlock(&g_hobj_lock);
    return o->obj;
}
static void hobj_del(uint32_t key, int kind) {
    unsigned h = (key >> 2) & (HBUCKETS - 1);
    pthread_mutex_lock(&g_hobj_lock);
    for (HObj **pp = &g_hobj[h]; *pp; pp = &(*pp)->next) {
        if ((*pp)->key == key && (*pp)->kind == kind) {
            HObj *o = *pp;
            *pp = o->next;
            if (kind == 0) pthread_mutex_destroy(o->obj); else pthread_cond_destroy(o->obj);
            free(o->obj);
            free(o);
            break;
        }
    }
    pthread_mutex_unlock(&g_hobj_lock);
}
/* bionic: mutex value bits 14-15 hold the type (0 normal, 1 recursive, 2 errorcheck) */
static pthread_mutex_t *MUT(uint32_t g) { return hobj_get(g, 0, (int)((LD32(g) >> 14) & 3)); }
void IMP_pthread_mutexattr_init(CPU *c) { ST32(R(0), 0); R(0) = 0; }
void IMP_pthread_mutexattr_destroy(CPU *c) { R(0) = 0; }
void IMP_pthread_mutexattr_settype(CPU *c) { ST32(R(0), R(1)); R(0) = 0; }
void IMP_pthread_mutex_init(CPU *c) {
    uint32_t type = R(1) ? LD32(R(1)) : 0;
    hobj_del(R(0), 0);
    ST32(R(0), (type & 3) << 14);
    MUT(R(0));
    R(0) = 0;
}
void IMP_pthread_mutex_destroy(CPU *c) { hobj_del(R(0), 0); R(0) = 0; }
void IMP_pthread_mutex_lock(CPU *c) { R(0) = (uint32_t)pthread_mutex_lock(MUT(R(0))); }
void IMP_pthread_mutex_trylock(CPU *c) { R(0) = (uint32_t)pthread_mutex_trylock(MUT(R(0))); }
void IMP_pthread_mutex_unlock(CPU *c) { R(0) = (uint32_t)pthread_mutex_unlock(MUT(R(0))); }
void IMP_pthread_cond_broadcast(CPU *c) { R(0) = (uint32_t)pthread_cond_broadcast(hobj_get(R(0), 1, 0)); }
void IMP_pthread_cond_signal(CPU *c) { R(0) = (uint32_t)pthread_cond_signal(hobj_get(R(0), 1, 0)); }
void IMP_pthread_cond_destroy(CPU *c) { hobj_del(R(0), 1); R(0) = 0; }
void IMP_pthread_cond_wait(CPU *c) { R(0) = (uint32_t)pthread_cond_wait(hobj_get(R(0), 1, 0), MUT(R(1))); }
void IMP_pthread_cond_timedwait(CPU *c) {
    struct timespec ts = { (time_t)(int32_t)LD32(R(2)), (long)(int32_t)LD32(R(2) + 4) };
    R(0) = (uint32_t)pthread_cond_timedwait(hobj_get(R(0), 1, 0), MUT(R(1)), &ts);
}
void IMP_pthread_self(CPU *c) { R(0) = (uint32_t)c->tid; }
void IMP_pthread_equal(CPU *c) { R(0) = R(0) == R(1); }
void IMP_pthread_join(CPU *c) { rt_log("guest pthread_join unsupported"); R(0) = 22; }
void IMP_pthread_detach(CPU *c) { R(0) = 0; }
static pthread_mutex_t g_once_lock = PTHREAD_MUTEX_INITIALIZER;
void IMP_pthread_once(CPU *c) {
    uint32_t ctl = R(0), fn = R(1);
    if (__atomic_load_n((uint32_t *)HPTR(ctl), __ATOMIC_ACQUIRE) == 2) { R(0) = 0; return; }
    pthread_mutex_lock(&g_once_lock);   /* recursive use of once is not supported */
    if (LD32(ctl) != 2) {
        ST32(ctl, 1);
        rt_call(c, fn, 0, 0);
        __atomic_store_n((uint32_t *)HPTR(ctl), 2, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_once_lock);
    R(0) = 0;
}
/* thread-specific data */
static uint32_t g_key_used[128], g_key_dtor[128];
void IMP_pthread_key_create(CPU *c) {
    for (int i = 1; i < 128; i++) {
        if (!__atomic_exchange_n(&g_key_used[i], 1, __ATOMIC_SEQ_CST)) {
            g_key_dtor[i] = R(1);
            ST32(R(0), (uint32_t)i);
            R(0) = 0;
            return;
        }
    }
    R(0) = 11; /* EAGAIN */
}
void IMP_pthread_key_delete(CPU *c) { if (R(0) < 128) g_key_used[R(0)] = 0; R(0) = 0; }
void IMP_pthread_getspecific(CPU *c) { R(0) = R(0) < 128 ? c->tls_keys[R(0)] : 0; }
void IMP_pthread_setspecific(CPU *c) { if (R(0) < 128) c->tls_keys[R(0)] = R(1); R(0) = 0; }

/* ================================================================ zlib */
typedef struct ZMap { uint32_t g; z_stream *z; int deflate; struct ZMap *next; } ZMap;
static ZMap *g_z;
static pthread_mutex_t g_z_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_zmsg;

static z_stream *zfind(uint32_t g, int create, int deflate) {
    pthread_mutex_lock(&g_z_lock);
    ZMap *m;
    for (m = g_z; m; m = m->next) if (m->g == g) break;
    if (!m && create) {
        m = calloc(1, sizeof *m);
        m->g = g;
        m->z = calloc(1, sizeof(z_stream));
        m->deflate = deflate;
        m->next = g_z;
        g_z = m;
    }
    pthread_mutex_unlock(&g_z_lock);
    return m ? m->z : NULL;
}
static void zdrop(uint32_t g) {
    pthread_mutex_lock(&g_z_lock);
    for (ZMap **pp = &g_z; *pp; pp = &(*pp)->next)
        if ((*pp)->g == g) { ZMap *m = *pp; *pp = m->next; free(m->z); free(m); break; }
    pthread_mutex_unlock(&g_z_lock);
}
static void zin(uint32_t g, z_stream *z) {
    z->next_in = (Bytef *)HPTR(LD32(g + 0));
    z->avail_in = LD32(g + 4);
    z->total_in = LD32(g + 8);
    z->next_out = (Bytef *)HPTR(LD32(g + 12));
    z->avail_out = LD32(g + 16);
    z->total_out = LD32(g + 20);
}
static void zout(uint32_t g, z_stream *z) {
    ST32(g + 0, z->next_in ? (uint32_t)(z->next_in - g_mem) : 0);
    ST32(g + 4, z->avail_in);
    ST32(g + 8, (uint32_t)z->total_in);
    ST32(g + 12, z->next_out ? (uint32_t)(z->next_out - g_mem) : 0);
    ST32(g + 16, z->avail_out);
    ST32(g + 20, (uint32_t)z->total_out);
    if (z->msg) {
        if (!g_zmsg) g_zmsg = g_calloc(256);
        strncpy((char *)g_mem + g_zmsg, z->msg, 255);
        ST32(g + 24, g_zmsg);
    } else ST32(g + 24, 0);
    ST32(g + 28, 0x5a5a5a5au);   /* opaque non-null "state" */
    ST32(g + 44, (uint32_t)z->data_type);
    ST32(g + 48, (uint32_t)z->adler);
}
void IMP_inflateInit_(CPU *c) {
    uint32_t g = R(0);
    zdrop(g);
    z_stream *z = zfind(g, 1, 0);
    zin(g, z);
    int r = inflateInit(z);
    zout(g, z);
    R(0) = (uint32_t)r;
}
void IMP_inflateInit2_(CPU *c) {
    uint32_t g = R(0);
    zdrop(g);
    z_stream *z = zfind(g, 1, 0);
    zin(g, z);
    int r = inflateInit2(z, (int)R(1));
    zout(g, z);
    R(0) = (uint32_t)r;
}
void IMP_deflateInit2_(CPU *c) {
    uint32_t g = R(0);
    zdrop(g);
    z_stream *z = zfind(g, 1, 1);
    zin(g, z);
    int r = deflateInit2(z, (int)R(1), (int)R(2), (int)R(3), (int)ARGW(c, 4), (int)ARGW(c, 5));
    zout(g, z);
    R(0) = (uint32_t)r;
}
#define ZOP(name, call) void IMP_##name(CPU *c) { \
    uint32_t g = R(0); z_stream *z = zfind(g, 0, 0); \
    if (!z) { R(0) = (uint32_t)Z_STREAM_ERROR; return; } \
    zin(g, z); int r = call; zout(g, z); R(0) = (uint32_t)r; }
ZOP(inflate, inflate(z, (int)R(1)))
ZOP(inflateReset, inflateReset(z))
ZOP(deflate, deflate(z, (int)R(1)))
ZOP(deflateReset, deflateReset(z))
void IMP_inflateEnd(CPU *c) {
    uint32_t g = R(0); z_stream *z = zfind(g, 0, 0);
    int r = z ? inflateEnd(z) : Z_STREAM_ERROR;
    zdrop(g); ST32(g + 28, 0); R(0) = (uint32_t)r;
}
void IMP_deflateEnd(CPU *c) {
    uint32_t g = R(0); z_stream *z = zfind(g, 0, 0);
    int r = z ? deflateEnd(z) : Z_STREAM_ERROR;
    zdrop(g); ST32(g + 28, 0); R(0) = (uint32_t)r;
}
void IMP_adler32(CPU *c) { R(0) = (uint32_t)adler32(R(0), (const Bytef *)HPTR(R(1)), R(2)); }
void IMP_crc32(CPU *c) { R(0) = (uint32_t)crc32(R(0), (const Bytef *)HPTR(R(1)), R(2)); }

/* ================================================================ GLES 1 */
void IMP_glBindTexture(CPU *c) { glBindTexture(R(0), R(1)); }
void IMP_glBlendFunc(CPU *c) { glBlendFunc(R(0), R(1)); }
void IMP_glColorPointer(CPU *c) { glColorPointer((GLint)R(0), R(1), (GLsizei)R(2), HPTR(R(3))); }
void IMP_glTexCoordPointer(CPU *c) { glTexCoordPointer((GLint)R(0), R(1), (GLsizei)R(2), HPTR(R(3))); }
void IMP_glVertexPointer(CPU *c) { glVertexPointer((GLint)R(0), R(1), (GLsizei)R(2), HPTR(R(3))); }
void IMP_glDeleteTextures(CPU *c) { glDeleteTextures((GLsizei)R(0), (const GLuint *)HPTR(R(1))); }
void IMP_glGenTextures(CPU *c) { glGenTextures((GLsizei)R(0), (GLuint *)HPTR(R(1))); }
void IMP_glDisable(CPU *c) { glDisable(R(0)); }
void IMP_glEnable(CPU *c) { glEnable(R(0)); }
void IMP_glEnableClientState(CPU *c) { glEnableClientState(R(0)); }
void IMP_glDrawArrays(CPU *c) { glDrawArrays(R(0), (GLint)R(1), (GLsizei)R(2)); }
void IMP_glLoadIdentity(CPU *c) { (void)c; glLoadIdentity(); }
void IMP_glLoadMatrixf(CPU *c) { glLoadMatrixf((const GLfloat *)HPTR(R(0))); }
void IMP_glMatrixMode(CPU *c) { glMatrixMode(R(0)); }
void IMP_glOrthof(CPU *c) {
    glOrthof(W2F(R(0)), W2F(R(1)), W2F(R(2)), W2F(R(3)), W2F(ARGW(c, 4)), W2F(ARGW(c, 5)));
}
void IMP_glScissor(CPU *c) { glScissor((GLint)R(0), (GLint)R(1), (GLsizei)R(2), (GLsizei)R(3)); }
void IMP_glViewport(CPU *c) { glViewport((GLint)R(0), (GLint)R(1), (GLsizei)R(2), (GLsizei)R(3)); }
void IMP_glTexParameteri(CPU *c) { glTexParameteri(R(0), R(1), (GLint)R(2)); }
void IMP_glTexImage2D(CPU *c) {
    glTexImage2D(R(0), (GLint)R(1), (GLint)R(2), (GLsizei)R(3), (GLsizei)ARGW(c, 4), (GLint)ARGW(c, 5),
                 ARGW(c, 6), ARGW(c, 7), HPTR(ARGW(c, 8)));
}
static uint32_t g_glstr[8];
void IMP_glGetString(CPU *c) {
    uint32_t n = R(0);
    int k = n >= GL_VENDOR && n <= GL_EXTENSIONS ? (int)(n - GL_VENDOR) : -1;
    const GLubyte *s = glGetString(n);
    if (!s || k < 0) { R(0) = 0; return; }
    if (!g_glstr[k]) g_glstr[k] = g_strdup((const char *)s);
    R(0) = g_glstr[k];
}
