/* printf / scanf family over guest varargs. */
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

/* VaReader: either the AAPCS register+stack sequence of a variadic call
 * (reg mode) or a guest va_list pointer (mem mode). */
typedef struct {
    CPU *c;
    int reg_mode;
    int idx;        /* reg mode: word index into r0..r3,stack */
    uint32_t ptr;   /* mem mode: guest address */
} VaReader;

void va_init_regs(VaReader *v, CPU *c, int first) { v->c = c; v->reg_mode = 1; v->idx = first; v->ptr = 0; }
void va_init_mem(VaReader *v, CPU *c, uint32_t ap) { v->c = c; v->reg_mode = 0; v->idx = 0; v->ptr = ap; }

uint32_t va_u32(VaReader *v) {
    if (v->reg_mode) return ARGW(v->c, v->idx++);
    uint32_t x = LD32(v->ptr);
    v->ptr += 4;
    return x;
}
uint64_t va_u64(VaReader *v) {
    if (v->reg_mode) {
        if (v->idx & 1) v->idx++;
        uint32_t lo = ARGW(v->c, v->idx), hi = ARGW(v->c, v->idx + 1);
        v->idx += 2;
        return ((uint64_t)hi << 32) | lo;
    }
    v->ptr = (v->ptr + 7) & ~7u;
    uint64_t x = ((uint64_t)LD32(v->ptr + 4) << 32) | LD32(v->ptr);
    v->ptr += 8;
    return x;
}
double va_f64(VaReader *v) { uint64_t u = va_u64(v); double d; memcpy(&d, &u, 8); return d; }

typedef struct { char *buf; size_t len, cap; } SBuf;
static void sb_put(SBuf *s, const char *p, size_t n) {
    if (s->len + n + 1 > s->cap) {
        s->cap = (s->len + n + 1) * 2;
        s->buf = realloc(s->buf, s->cap);
    }
    memcpy(s->buf + s->len, p, n);
    s->len += n;
    s->buf[s->len] = 0;
}

/* Returns malloc'd host string. */
char *rt_vformat(const char *fmt, VaReader *va) {
    SBuf sb = {0};
    sb_put(&sb, "", 0);
    char tmp[512];
    while (*fmt) {
        if (*fmt != '%') {
            const char *p = fmt;
            while (*p && *p != '%') p++;
            sb_put(&sb, fmt, p - fmt);
            fmt = p;
            continue;
        }
        const char *start = fmt++;
        if (*fmt == '%') { sb_put(&sb, "%", 1); fmt++; continue; }
        char spec[64];
        int sp = 0;
        spec[sp++] = '%';
        int width = 0, prec = 0, has_w = 0, has_p = 0;
        while (*fmt && strchr("-+ #0'", *fmt)) { if (sp < 40) spec[sp++] = *fmt; fmt++; }
        if (*fmt == '*') { width = (int32_t)va_u32(va); has_w = 1; fmt++; }
        else while (*fmt >= '0' && *fmt <= '9') { if (sp < 40) spec[sp++] = *fmt; fmt++; }
        if (has_w) sp += snprintf(spec + sp, 16, "%d", width);
        if (*fmt == '.') {
            spec[sp++] = '.';
            fmt++;
            if (*fmt == '*') { prec = (int32_t)va_u32(va); has_p = 1; fmt++; sp += snprintf(spec + sp, 16, "%d", prec); }
            else while (*fmt >= '0' && *fmt <= '9') { if (sp < 50) spec[sp++] = *fmt; fmt++; }
        }
        int lng = 0; /* 0 int, 1 long(32), 2 long long, 3 short, 4 char, 5 size_t */
        for (;;) {
            if (*fmt == 'l') { lng = lng == 1 ? 2 : 1; fmt++; }
            else if (*fmt == 'h') { lng = lng == 3 ? 4 : 3; fmt++; }
            else if (*fmt == 'q' || *fmt == 'j' || *fmt == 'L') { lng = 2; fmt++; }
            else if (*fmt == 'z' || *fmt == 't') { lng = 5; fmt++; }
            else break;
        }
        char conv = *fmt;
        if (!conv) break;
        fmt++;
        int n = 0;
        switch (conv) {
        case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': {
            if (lng == 2) {
                uint64_t x = va_u64(va);
                spec[sp++] = 'l'; spec[sp++] = 'l'; spec[sp++] = conv; spec[sp] = 0;
                n = snprintf(tmp, sizeof tmp, spec, (unsigned long long)x);
            } else {
                uint32_t x = va_u32(va);
                if (lng == 3) x = (conv == 'd' || conv == 'i') ? (uint32_t)(int32_t)(int16_t)x : (uint16_t)x;
                if (lng == 4) x = (conv == 'd' || conv == 'i') ? (uint32_t)(int32_t)(int8_t)x : (uint8_t)x;
                spec[sp++] = conv; spec[sp] = 0;
                n = snprintf(tmp, sizeof tmp, spec, x);
            }
            break;
        }
        case 'c': {
            uint32_t x = va_u32(va);
            spec[sp++] = 'c'; spec[sp] = 0;
            n = snprintf(tmp, sizeof tmp, spec, (int)x);
            break;
        }
        case 'p': {
            uint32_t x = va_u32(va);
            n = snprintf(tmp, sizeof tmp, "0x%x", x);
            break;
        }
        case 's': {
            uint32_t x = va_u32(va);
            if (lng == 1) {
                /* wide string */
                const int32_t *w = (const int32_t *)HPTR(x);
                SBuf ws = {0};
                sb_put(&ws, "", 0);
                for (; w && *w; w++) { char ch = (char)(*w < 128 ? *w : '?'); sb_put(&ws, &ch, 1); }
                spec[sp++] = 's'; spec[sp] = 0;
                int need = snprintf(NULL, 0, spec, ws.buf);
                char *big = malloc(need + 1);
                snprintf(big, need + 1, spec, ws.buf);
                sb_put(&sb, big, need);
                free(big); free(ws.buf);
                continue;
            }
            const char *s = x ? GSTR(x) : "(null)";
            spec[sp++] = 's'; spec[sp] = 0;
            int need = snprintf(NULL, 0, spec, s);
            char *big = malloc(need + 1);
            snprintf(big, need + 1, spec, s);
            sb_put(&sb, big, need);
            free(big);
            continue;
        }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            double d = va_f64(va);
            spec[sp++] = conv; spec[sp] = 0;
            n = snprintf(tmp, sizeof tmp, spec, d);
            break;
        }
        case 'n': {
            uint32_t p = va_u32(va);
            if (p) ST32(p, (uint32_t)sb.len);
            continue;
        }
        default:
            sb_put(&sb, start, fmt - start);
            continue;
        }
        if (n > (int)sizeof tmp - 1) n = sizeof tmp - 1;
        if (n > 0) sb_put(&sb, tmp, n);
    }
    return sb.buf;
}

/* scanf: rewrite the format for host sizes and pass host pointers. */
int rt_vscan(const char *str, const char *fmt, VaReader *va) {
    char f2[1024];
    void *ptrs[32];
    int np = 0, o = 0;
    for (const char *p = fmt; *p && o < (int)sizeof f2 - 4; ) {
        if (*p != '%') { f2[o++] = *p++; continue; }
        f2[o++] = *p++;
        if (*p == '%') { f2[o++] = *p++; continue; }
        int suppress = 0;
        if (*p == '*') { suppress = 1; f2[o++] = *p++; }
        while (*p >= '0' && *p <= '9') f2[o++] = *p++;
        int lng = 0;
        for (;;) {
            if (*p == 'l') { lng = lng == 1 ? 2 : 1; p++; }
            else if (*p == 'h') { f2[o++] = 'h'; p++; }
            else if (*p == 'q' || *p == 'j' || *p == 'L') { lng = 2; p++; }
            else if (*p == 'z' || *p == 't') { p++; }
            else break;
        }
        char conv = *p;
        if (!conv) break;
        if (conv == '[') {
            f2[o++] = *p++;
            if (*p == '^') f2[o++] = *p++;
            if (*p == ']') f2[o++] = *p++;
            while (*p && *p != ']') f2[o++] = *p++;
            if (*p) f2[o++] = *p++;
        } else {
            p++;
            if (strchr("eEfgGaA", conv) && lng == 1) f2[o++] = 'l';
            if (strchr("eEfgGaA", conv) && lng == 2) f2[o++] = 'l';  /* long double == double */
            if (strchr("diouxXn", conv) && lng == 2) { f2[o++] = 'l'; f2[o++] = 'l'; }
            if (conv == 'p') conv = 'x';
            f2[o++] = conv;
        }
        if (!suppress && np < 32) ptrs[np++] = HPTR(va_u32(va));
    }
    f2[o] = 0;
    while (np < 32) ptrs[np++] = 0;
    return sscanf(str, f2, ptrs[0], ptrs[1], ptrs[2], ptrs[3], ptrs[4], ptrs[5], ptrs[6], ptrs[7],
                  ptrs[8], ptrs[9], ptrs[10], ptrs[11], ptrs[12], ptrs[13], ptrs[14], ptrs[15],
                  ptrs[16], ptrs[17], ptrs[18], ptrs[19], ptrs[20], ptrs[21], ptrs[22], ptrs[23],
                  ptrs[24], ptrs[25], ptrs[26], ptrs[27], ptrs[28], ptrs[29], ptrs[30], ptrs[31]);
}
