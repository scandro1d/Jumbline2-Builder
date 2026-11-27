/* JNI bridge: a 32-bit JNIEnv / JavaVM in guest memory whose function
 * tables point at thunks forwarded to the real (64-bit) JNI. */
#include "rt.h"
#include "rt_jni.h"
#include <stdlib.h>
#include <pthread.h>

#define JNI_DATA 0xFB000000u           /* guest tables live here */
#define ENV_TABLE (JNI_DATA)            /* 233 words */
#define VM_TABLE (JNI_DATA + 0x400)     /* 8 words */
#define GUEST_VM (JNI_DATA + 0x500)     /* JavaVM struct: one word */
#define VM_THUNK_OFF 0x200

JavaVM *g_vm;

/* ------------------------------------------------------------------ handles */
#define LOCAL_TAG 0x40000000u
#define GLOBAL_TAG 0x60000000u
#define MID_TAG 0x50000000u
#define FID_TAG 0x58000000u
#define TAG_MASK 0xF8000000u

static jobject *g_globals;
static int g_nglobals, g_capglobals;
static pthread_mutex_t g_ref_lock = PTHREAD_MUTEX_INITIALIZER;

uint32_t jni_local(CPU *c, jobject o) {
    if (!o) return 0;
    if (c->nlrefs == c->caplrefs) {
        c->caplrefs = c->caplrefs ? c->caplrefs * 2 : 256;
        c->lrefs = realloc(c->lrefs, sizeof(void *) * c->caplrefs);
    }
    c->lrefs[c->nlrefs] = o;
    return LOCAL_TAG + 4u * (uint32_t)c->nlrefs++;
}

static uint32_t jni_global(jobject o) {
    if (!o) return 0;
    pthread_mutex_lock(&g_ref_lock);
    int i;
    for (i = 0; i < g_nglobals; i++) if (!g_globals[i]) break;
    if (i == g_nglobals) {
        if (g_nglobals == g_capglobals) {
            g_capglobals = g_capglobals ? g_capglobals * 2 : 256;
            g_globals = realloc(g_globals, sizeof(jobject) * g_capglobals);
        }
        g_nglobals++;
    }
    g_globals[i] = o;
    pthread_mutex_unlock(&g_ref_lock);
    return GLOBAL_TAG + 4u * (uint32_t)i;
}

jobject jni_host(CPU *c, uint32_t g) {
    if (!g) return NULL;
    if ((g & TAG_MASK) == LOCAL_TAG && g < GLOBAL_TAG) {
        uint32_t i = (g - LOCAL_TAG) / 4;
        if ((int)i < c->nlrefs) return c->lrefs[i];
        rt_log("JNI: stale local ref %08x", g);
        return NULL;
    }
    if (g >= GLOBAL_TAG && g < GLOBAL_TAG + 0x08000000u) {
        uint32_t i = (g - GLOBAL_TAG) / 4;
        if ((int)i < g_nglobals) return g_globals[i];
    }
    rt_log("JNI: bad reference %08x", g);
    return NULL;
}

/* method / field ids */
typedef struct { void *id; char ret; char args[48]; int nargs; int is_static; } MethodInfo;
typedef struct { void *id; char type; } FieldInfo;
static MethodInfo *g_mids; static int g_nmids, g_capmids;
static FieldInfo *g_fids; static int g_nfids, g_capfids;

static char sig_type(const char **p) {
    char t = **p;
    if (t == 'L') { while (**p && **p != ';') (*p)++; if (**p) (*p)++; return 'L'; }
    if (t == '[') { while (**p == '[') (*p)++; sig_type(p); return 'L'; }
    (*p)++;
    return t;
}

static uint32_t reg_method(void *id, const char *sig, int is_static) {
    if (!id) return 0;
    pthread_mutex_lock(&g_ref_lock);
    for (int i = 0; i < g_nmids; i++)
        if (g_mids[i].id == id) { pthread_mutex_unlock(&g_ref_lock); return MID_TAG + 4u * i; }
    if (g_nmids == g_capmids) {
        g_capmids = g_capmids ? g_capmids * 2 : 128;
        g_mids = realloc(g_mids, sizeof(MethodInfo) * g_capmids);
    }
    MethodInfo *m = &g_mids[g_nmids];
    memset(m, 0, sizeof *m);
    m->id = id;
    m->is_static = is_static;
    const char *p = sig + 1;
    while (*p && *p != ')' && m->nargs < 47) m->args[m->nargs++] = sig_type(&p);
    if (*p == ')') p++;
    m->ret = sig_type(&p);
    pthread_mutex_unlock(&g_ref_lock);
    return MID_TAG + 4u * (uint32_t)g_nmids++;
}
static MethodInfo *get_method(uint32_t g) {
    uint32_t i = (g - MID_TAG) / 4;
    if ((g & TAG_MASK) != MID_TAG || (int)i >= g_nmids) return NULL;
    return &g_mids[i];
}
static uint32_t reg_field(void *id, const char *sig) {
    if (!id) return 0;
    pthread_mutex_lock(&g_ref_lock);
    for (int i = 0; i < g_nfids; i++)
        if (g_fids[i].id == id) { pthread_mutex_unlock(&g_ref_lock); return FID_TAG + 4u * i; }
    if (g_nfids == g_capfids) {
        g_capfids = g_capfids ? g_capfids * 2 : 128;
        g_fids = realloc(g_fids, sizeof(FieldInfo) * g_capfids);
    }
    g_fids[g_nfids].id = id;
    const char *p = sig;
    g_fids[g_nfids].type = sig_type(&p);
    pthread_mutex_unlock(&g_ref_lock);
    return FID_TAG + 4u * (uint32_t)g_nfids++;
}
static FieldInfo *get_field(uint32_t g) {
    uint32_t i = (g - FID_TAG) / 4;
    if ((g & TAG_MASK) != FID_TAG || (int)i >= g_nfids) return NULL;
    return &g_fids[i];
}

/* ------------------------------------------------------------------ setup */
void rt_jni_global_init(void) {
    rt_commit(JNI_DATA, 0x1000);
    for (int i = 0; i < 233; i++) ST32(ENV_TABLE + 4 * i, JNI_THUNK_BASE + 4 * i);
    for (int i = 0; i < 8; i++) ST32(VM_TABLE + 4 * i, JNI_THUNK_BASE + 4 * (VM_THUNK_OFF + i));
    ST32(GUEST_VM, VM_TABLE);
}
void rt_jni_thread_init(CPU *c) { ST32(c->env_addr, ENV_TABLE); }
uint32_t rt_guest_vm(void) { return GUEST_VM; }

static JNIEnv *HENV(CPU *c) {
    if (!c->host_env && g_vm) (*g_vm)->GetEnv(g_vm, &c->host_env, JNI_VERSION_1_6);
    if (!c->host_env) rt_trap(c, "JNI call without host env", R(14));
    return (JNIEnv *)c->host_env;
}

CPU *jni_enter(JNIEnv *env, int *mark) {
    CPU *c = rt_cpu();
    c->host_env = env;
    *mark = c->nlrefs;
    return c;
}
void jni_leave(CPU *c, int mark) { c->nlrefs = mark; }

/* ------------------------------------------------------------------ args */
typedef struct { CPU *c; int reg_mode; int idx; uint32_t ptr; } VaReader;
void va_init_regs(VaReader *v, CPU *c, int first);
void va_init_mem(VaReader *v, CPU *c, uint32_t ap);
uint32_t va_u32(VaReader *v);
uint64_t va_u64(VaReader *v);
double va_f64(VaReader *v);

/* build host jvalues from guest varargs/va_list (variant 0/1) or jvalue* (2) */
static void build_args(CPU *c, MethodInfo *m, int variant, int first, jvalue *out) {
    VaReader va;
    if (variant == 0) va_init_regs(&va, c, first);
    else if (variant == 1) va_init_mem(&va, c, ARGW(c, first));
    uint32_t arr = variant == 2 ? ARGW(c, first) : 0;
    for (int i = 0; i < m->nargs; i++) {
        char t = m->args[i];
        if (variant == 2) {
            uint32_t a = arr + 8 * i;
            switch (t) {
            case 'Z': out[i].z = (jboolean)LD8(a); break;
            case 'B': out[i].b = (jbyte)LD8(a); break;
            case 'C': out[i].c = (jchar)LD16(a); break;
            case 'S': out[i].s = (jshort)LD16(a); break;
            case 'I': out[i].i = (jint)LD32(a); break;
            case 'J': out[i].j = (jlong)(((uint64_t)LD32(a + 4) << 32) | LD32(a)); break;
            case 'F': out[i].f = W2F(LD32(a)); break;
            case 'D': out[i].d = W2D(LD32(a), LD32(a + 4)); break;
            default: out[i].l = jni_host(c, LD32(a)); break;
            }
            continue;
        }
        switch (t) {
        case 'Z': out[i].z = (jboolean)va_u32(&va); break;
        case 'B': out[i].b = (jbyte)va_u32(&va); break;
        case 'C': out[i].c = (jchar)va_u32(&va); break;
        case 'S': out[i].s = (jshort)va_u32(&va); break;
        case 'I': out[i].i = (jint)va_u32(&va); break;
        case 'J': out[i].j = (jlong)va_u64(&va); break;
        case 'F': out[i].f = (float)va_f64(&va); break;   /* promoted */
        case 'D': out[i].d = va_f64(&va); break;
        default: out[i].l = jni_host(c, va_u32(&va)); break;
        }
    }
}

static void set_ret(CPU *c, char t, jvalue v) {
    switch (t) {
    case 'Z': R(0) = v.z; break;
    case 'B': R(0) = (uint32_t)(int32_t)v.b; break;
    case 'C': R(0) = v.c; break;
    case 'S': R(0) = (uint32_t)(int32_t)v.s; break;
    case 'I': R(0) = (uint32_t)v.i; break;
    case 'J': RET_64(c, (uint64_t)v.j); break;
    case 'F': R(0) = F2W(v.f); break;
    case 'D': RET_D(c, v.d); break;
    case 'V': break;
    default: R(0) = jni_local(c, v.l); break;
    }
}

static const char TYPES10[] = "LZBCSIJFDV";
static const char TYPES9[] = "LZBCSIJFD";
static const char PRIM8[] = "ZBCSIJFD";
static const int PSIZE[] = {1, 1, 2, 2, 4, 8, 4, 8};

static jvalue call_method(JNIEnv *e, int kind, char t, jobject obj, jclass cls, jmethodID id, jvalue *a) {
    jvalue r; r.j = 0;
#define CALLT(T, fld, Type) \
    if (kind == 0) r.fld = (*e)->Call##Type##MethodA(e, obj, id, a); \
    else if (kind == 1) r.fld = (*e)->CallNonvirtual##Type##MethodA(e, obj, cls, id, a); \
    else r.fld = (*e)->CallStatic##Type##MethodA(e, cls, id, a);
    switch (t) {
    case 'L': CALLT(L, l, Object) break;
    case 'Z': CALLT(Z, z, Boolean) break;
    case 'B': CALLT(B, b, Byte) break;
    case 'C': CALLT(C, c, Char) break;
    case 'S': CALLT(S, s, Short) break;
    case 'I': CALLT(I, i, Int) break;
    case 'J': CALLT(J, j, Long) break;
    case 'F': CALLT(F, f, Float) break;
    case 'D': CALLT(D, d, Double) break;
    case 'V':
        if (kind == 0) (*e)->CallVoidMethodA(e, obj, id, a);
        else if (kind == 1) (*e)->CallNonvirtualVoidMethodA(e, obj, cls, id, a);
        else (*e)->CallStaticVoidMethodA(e, cls, id, a);
        break;
    }
    return r;
}

/* ------------------------------------------------------------------ fields */
static void get_field_val(CPU *c, JNIEnv *e, int is_static, jobject o, FieldInfo *f) {
    jvalue v; v.j = 0;
    jfieldID id = (jfieldID)f->id;
#define GETF(fld, Type) v.fld = is_static ? (*e)->GetStatic##Type##Field(e, (jclass)o, id) : (*e)->Get##Type##Field(e, o, id)
    switch (f->type) {
    case 'Z': GETF(z, Boolean); break;
    case 'B': GETF(b, Byte); break;
    case 'C': GETF(c, Char); break;
    case 'S': GETF(s, Short); break;
    case 'I': GETF(i, Int); break;
    case 'J': GETF(j, Long); break;
    case 'F': GETF(f, Float); break;
    case 'D': GETF(d, Double); break;
    default: GETF(l, Object); break;
    }
    set_ret(c, f->type, v);
}
static void set_field_val(CPU *c, JNIEnv *e, int is_static, jobject o, FieldInfo *f) {
    VaReader va;
    va_init_regs(&va, c, 3);
    jfieldID id = (jfieldID)f->id;
#define SETF(Type, val) do { if (is_static) (*e)->SetStatic##Type##Field(e, (jclass)o, id, val); else (*e)->Set##Type##Field(e, o, id, val); } while (0)
    switch (f->type) {
    case 'Z': SETF(Boolean, (jboolean)va_u32(&va)); break;
    case 'B': SETF(Byte, (jbyte)va_u32(&va)); break;
    case 'C': SETF(Char, (jchar)va_u32(&va)); break;
    case 'S': SETF(Short, (jshort)va_u32(&va)); break;
    case 'I': SETF(Int, (jint)va_u32(&va)); break;
    case 'J': SETF(Long, (jlong)va_u64(&va)); break;
    case 'F': SETF(Float, W2F(va_u32(&va))); break;
    case 'D': { uint64_t u = va_u64(&va); double d; memcpy(&d, &u, 8); SETF(Double, d); break; }
    default: SETF(Object, jni_host(c, va_u32(&va))); break;
    }
}

/* ------------------------------------------------------------------ arrays */
static jarray new_prim_array(JNIEnv *e, int p, jsize n) {
    switch (p) {
    case 0: return (*e)->NewBooleanArray(e, n);
    case 1: return (*e)->NewByteArray(e, n);
    case 2: return (*e)->NewCharArray(e, n);
    case 3: return (*e)->NewShortArray(e, n);
    case 4: return (*e)->NewIntArray(e, n);
    case 5: return (*e)->NewLongArray(e, n);
    case 6: return (*e)->NewFloatArray(e, n);
    default: return (*e)->NewDoubleArray(e, n);
    }
}
static void prim_region(JNIEnv *e, int p, int set, jarray a, jsize start, jsize len, void *buf) {
#define REG(T, J) if (set) (*e)->Set##T##ArrayRegion(e, (J)a, start, len, buf); else (*e)->Get##T##ArrayRegion(e, (J)a, start, len, buf)
    switch (p) {
    case 0: REG(Boolean, jbooleanArray); break;
    case 1: REG(Byte, jbyteArray); break;
    case 2: REG(Char, jcharArray); break;
    case 3: REG(Short, jshortArray); break;
    case 4: REG(Int, jintArray); break;
    case 5: REG(Long, jlongArray); break;
    case 6: REG(Float, jfloatArray); break;
    default: REG(Double, jdoubleArray); break;
    }
}

/* ------------------------------------------------------------------ dispatch */
static const char *jni_name(int i);

static void vm_call(CPU *c, int i) {
    switch (i) {
    case 3: R(0) = (uint32_t)JNI_ERR; return;      /* DestroyJavaVM */
    case 4: case 7: {                              /* AttachCurrentThread(AsDaemon) */
        JNIEnv *e = NULL;
        jint r = i == 4 ? (*g_vm)->AttachCurrentThread(g_vm, &e, NULL)
                        : (*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &e, NULL);
        if (r == JNI_OK) { c->host_env = e; if (R(1)) ST32(R(1), c->env_addr); }
        R(0) = (uint32_t)r;
        return;
    }
    case 5: R(0) = (uint32_t)(*g_vm)->DetachCurrentThread(g_vm); c->host_env = NULL; return;
    case 6: {                                      /* GetEnv */
        void *e = NULL;
        jint r = (*g_vm)->GetEnv(g_vm, &e, (jint)R(2));
        if (r == JNI_OK) { c->host_env = e; if (R(1)) ST32(R(1), c->env_addr); }
        else if (R(1)) ST32(R(1), 0);
        R(0) = (uint32_t)r;
        return;
    }
    }
    rt_trap(c, "unsupported JavaVM function", i);
}

void rt_jni_dispatch(CPU *c, uint32_t addr) {
    int i = (int)((addr - JNI_THUNK_BASE) / 4);
    if (i >= VM_THUNK_OFF) { vm_call(c, i - VM_THUNK_OFF); return; }
    JNIEnv *e = HENV(c);
    jvalue args[48];
    /* Call<T>Method / CallNonvirtual / CallStatic */
    if ((i >= 34 && i <= 93) || (i >= 114 && i <= 143)) {
        int kind = i >= 114 ? 2 : i >= 64 ? 1 : 0;
        int base = kind == 2 ? 114 : kind == 1 ? 64 : 34;
        int t = (i - base) / 3, variant = (i - base) % 3;
        jobject obj = NULL; jclass cls = NULL; uint32_t mid; int first;
        if (kind == 0) { obj = jni_host(c, R(1)); mid = R(2); first = 3; }
        else if (kind == 1) { obj = jni_host(c, R(1)); cls = jni_host(c, R(2)); mid = R(3); first = 4; }
        else { cls = jni_host(c, R(1)); mid = R(2); first = 3; }
        MethodInfo *m = get_method(mid);
        if (!m) rt_trap(c, "JNI call with bad method id", mid);
        build_args(c, m, variant, first, args);
        jvalue r = call_method(e, kind, TYPES10[t], obj, cls, (jmethodID)m->id, args);
        set_ret(c, TYPES10[t], r);
        return;
    }
    if (i >= 95 && i <= 103) { FieldInfo *f = get_field(R(2)); get_field_val(c, e, 0, jni_host(c, R(1)), f); return; }
    if (i >= 104 && i <= 112) { FieldInfo *f = get_field(R(2)); set_field_val(c, e, 0, jni_host(c, R(1)), f); return; }
    if (i >= 145 && i <= 153) { FieldInfo *f = get_field(R(2)); get_field_val(c, e, 1, jni_host(c, R(1)), f); return; }
    if (i >= 154 && i <= 162) { FieldInfo *f = get_field(R(2)); set_field_val(c, e, 1, jni_host(c, R(1)), f); return; }
    if (i >= 175 && i <= 182) { R(0) = jni_local(c, new_prim_array(e, i - 175, (jsize)R(1))); return; }
    if (i >= 183 && i <= 190) {                    /* Get<P>ArrayElements */
        int p = i - 183;
        jarray a = jni_host(c, R(1));
        jsize n = (*e)->GetArrayLength(e, a);
        uint32_t g = g_malloc((uint32_t)(n * PSIZE[p]) + 8);
        prim_region(e, p, 0, a, 0, n, HPTR(g));
        if (R(2)) ST8(R(2), 1);
        R(0) = g;
        return;
    }
    if (i >= 191 && i <= 198) {                    /* Release<P>ArrayElements */
        int p = i - 191;
        jarray a = jni_host(c, R(1));
        uint32_t g = R(2), mode = R(3);
        if (mode != JNI_ABORT) prim_region(e, p, 1, a, 0, (*e)->GetArrayLength(e, a), HPTR(g));
        if (mode != JNI_COMMIT) g_free(g);
        return;
    }
    if (i >= 199 && i <= 214) {                    /* Get/Set<P>ArrayRegion */
        int set = i >= 207, p = i - (set ? 207 : 199);
        prim_region(e, p, set, jni_host(c, R(1)), (jsize)R(2), (jsize)R(3), HPTR(ARGW(c, 4)));
        return;
    }
    switch (i) {
    case 4: R(0) = (uint32_t)(*e)->GetVersion(e); return;
    case 6: R(0) = jni_local(c, (*e)->FindClass(e, GSTR(R(1)))); return;
    case 10: R(0) = jni_local(c, (*e)->GetSuperclass(e, jni_host(c, R(1)))); return;
    case 11: R(0) = (*e)->IsAssignableFrom(e, jni_host(c, R(1)), jni_host(c, R(2))); return;
    case 13: R(0) = (uint32_t)(*e)->Throw(e, jni_host(c, R(1))); return;
    case 14: R(0) = (uint32_t)(*e)->ThrowNew(e, jni_host(c, R(1)), GSTR(R(2))); return;
    case 15: R(0) = jni_local(c, (*e)->ExceptionOccurred(e)); return;
    case 16: (*e)->ExceptionDescribe(e); return;
    case 17: (*e)->ExceptionClear(e); return;
    case 18: rt_log("guest FatalError: %s", GSTR(R(1))); rt_trap(c, "JNI FatalError", R(14));
    case 19: R(0) = (uint32_t)(*e)->PushLocalFrame(e, (jint)R(1)); return;
    case 20: R(0) = jni_local(c, (*e)->PopLocalFrame(e, jni_host(c, R(1)))); return;
    case 21: R(0) = jni_global((*e)->NewGlobalRef(e, jni_host(c, R(1)))); return;
    case 22: {
        uint32_t g = R(1);
        jobject o = jni_host(c, g);
        if (o && g >= GLOBAL_TAG) {
            (*e)->DeleteGlobalRef(e, o);
            pthread_mutex_lock(&g_ref_lock);
            g_globals[(g - GLOBAL_TAG) / 4] = NULL;
            pthread_mutex_unlock(&g_ref_lock);
        }
        return;
    }
    case 23: {
        uint32_t g = R(1);
        if (g >= LOCAL_TAG && g < GLOBAL_TAG) {
            uint32_t k = (g - LOCAL_TAG) / 4;
            if ((int)k < c->nlrefs && c->lrefs[k]) { (*e)->DeleteLocalRef(e, c->lrefs[k]); c->lrefs[k] = NULL; }
        }
        return;
    }
    case 24: R(0) = (*e)->IsSameObject(e, jni_host(c, R(1)), jni_host(c, R(2))); return;
    case 25: R(0) = jni_local(c, (*e)->NewLocalRef(e, jni_host(c, R(1)))); return;
    case 26: R(0) = (uint32_t)(*e)->EnsureLocalCapacity(e, (jint)R(1)); return;
    case 27: R(0) = jni_local(c, (*e)->AllocObject(e, jni_host(c, R(1)))); return;
    case 28: case 29: case 30: {
        MethodInfo *m = get_method(R(2));
        if (!m) rt_trap(c, "NewObject bad method id", R(2));
        build_args(c, m, i - 28, 3, args);
        R(0) = jni_local(c, (*e)->NewObjectA(e, jni_host(c, R(1)), (jmethodID)m->id, args));
        return;
    }
    case 31: R(0) = jni_local(c, (*e)->GetObjectClass(e, jni_host(c, R(1)))); return;
    case 32: R(0) = (*e)->IsInstanceOf(e, jni_host(c, R(1)), jni_host(c, R(2))); return;
    case 33: case 113: {
        const char *sig = GSTR(R(3));
        void *id = i == 33 ? (void *)(*e)->GetMethodID(e, jni_host(c, R(1)), GSTR(R(2)), sig)
                           : (void *)(*e)->GetStaticMethodID(e, jni_host(c, R(1)), GSTR(R(2)), sig);
        R(0) = reg_method(id, sig, i == 113);
        return;
    }
    case 94: case 144: {
        const char *sig = GSTR(R(3));
        void *id = i == 94 ? (void *)(*e)->GetFieldID(e, jni_host(c, R(1)), GSTR(R(2)), sig)
                           : (void *)(*e)->GetStaticFieldID(e, jni_host(c, R(1)), GSTR(R(2)), sig);
        R(0) = reg_field(id, sig);
        return;
    }
    case 163: R(0) = jni_local(c, (*e)->NewString(e, (const jchar *)HPTR(R(1)), (jsize)R(2))); return;
    case 164: R(0) = (uint32_t)(*e)->GetStringLength(e, jni_host(c, R(1))); return;
    case 165: case 224: {                          /* GetStringChars / Critical */
        jstring s = jni_host(c, R(1));
        jsize n = (*e)->GetStringLength(e, s);
        uint32_t g = g_malloc(2u * (uint32_t)n + 2);
        (*e)->GetStringRegion(e, s, 0, n, (jchar *)HPTR(g));
        ST16(g + 2 * n, 0);
        if (i == 165 && R(2)) ST8(R(2), 1);
        R(0) = g;
        return;
    }
    case 166: case 170: case 225: g_free(R(2)); return;
    case 167: R(0) = jni_local(c, (*e)->NewStringUTF(e, GSTR(R(1)))); return;
    case 168: R(0) = (uint32_t)(*e)->GetStringUTFLength(e, jni_host(c, R(1))); return;
    case 169: {
        jstring s = jni_host(c, R(1));
        const char *h = s ? (*e)->GetStringUTFChars(e, s, NULL) : NULL;
        R(0) = h ? g_strdup(h) : 0;
        if (h) (*e)->ReleaseStringUTFChars(e, s, h);
        if (R(2)) ST8(R(2), 1);
        return;
    }
    case 171: R(0) = (uint32_t)(*e)->GetArrayLength(e, jni_host(c, R(1))); return;
    case 172: R(0) = jni_local(c, (*e)->NewObjectArray(e, (jsize)R(1), jni_host(c, R(2)), jni_host(c, R(3)))); return;
    case 173: R(0) = jni_local(c, (*e)->GetObjectArrayElement(e, jni_host(c, R(1)), (jsize)R(2))); return;
    case 174: (*e)->SetObjectArrayElement(e, jni_host(c, R(1)), (jsize)R(2), jni_host(c, R(3))); return;
    case 215: rt_log("guest RegisterNatives ignored (%d methods)", (int)R(3)); R(0) = 0; return;
    case 216: R(0) = 0; return;
    case 217: R(0) = (uint32_t)(*e)->MonitorEnter(e, jni_host(c, R(1))); return;
    case 218: R(0) = (uint32_t)(*e)->MonitorExit(e, jni_host(c, R(1))); return;
    case 219: ST32(R(1), GUEST_VM); R(0) = 0; return;
    case 220: (*e)->GetStringRegion(e, jni_host(c, R(1)), (jsize)R(2), (jsize)R(3), (jchar *)HPTR(ARGW(c, 4))); return;
    case 221: (*e)->GetStringUTFRegion(e, jni_host(c, R(1)), (jsize)R(2), (jsize)R(3), (char *)HPTR(ARGW(c, 4))); return;
    case 226: R(0) = jni_global((*e)->NewGlobalRef(e, jni_host(c, R(1)))); return;  /* weak as strong */
    case 227: {
        uint32_t g = R(1);
        jobject o = jni_host(c, g);
        if (o && g >= GLOBAL_TAG) { (*e)->DeleteGlobalRef(e, o); g_globals[(g - GLOBAL_TAG) / 4] = NULL; }
        return;
    }
    case 228: R(0) = (*e)->ExceptionCheck(e); return;
    case 232: R(0) = (uint32_t)(*e)->GetObjectRefType(e, jni_host(c, R(1))); return;
    }
    rt_log("unsupported JNI function %d (%s)", i, jni_name(i));
    rt_trap(c, "unsupported JNI function", (uint32_t)i);
}

static const char *jni_name(int i) {
    switch (i) {
    case 5: return "DefineClass"; case 7: return "FromReflectedMethod"; case 8: return "FromReflectedField";
    case 9: return "ToReflectedMethod"; case 12: return "ToReflectedField";
    case 222: return "GetPrimitiveArrayCritical"; case 223: return "ReleasePrimitiveArrayCritical";
    case 229: return "NewDirectByteBuffer"; case 230: return "GetDirectBufferAddress";
    case 231: return "GetDirectBufferCapacity";
    }
    return "?";
}

/* ------------------------------------------------------------------ entry */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    rt_init();
    CPU *c = rt_cpu();
    JNIEnv *env = NULL;
    (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    int mark;
    jni_enter(env, &mark);
    uint32_t a[2] = { GUEST_VM, 0 };
    uint32_t r = rt_call(c, SYM_JNI_OnLoad, 2, a);
    jni_leave(c, mark);
    rt_log("guest JNI_OnLoad -> %x", r);
    return (jint)r;
}
