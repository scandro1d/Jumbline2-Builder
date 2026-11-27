"""Generate host JNI export trampolines (Java_* functions) that marshal
arguments into guest registers/stack and call the recompiled guest code.

Usage: python gen_exports.py <dexdump.txt> <gen_jni_exports.txt> <out.c>"""
import re
import sys

CT = {'Z': 'jboolean', 'B': 'jbyte', 'C': 'jchar', 'S': 'jshort', 'I': 'jint',
      'J': 'jlong', 'F': 'jfloat', 'D': 'jdouble', 'L': 'jobject', 'V': 'void'}


def parse_natives(path):
    out = {}
    cls = name = typ = None
    for line in open(path, encoding='utf-8', errors='replace'):
        m = re.search(r"Class descriptor\s*:\s*'L([^;]+);'", line)
        if m:
            cls = m.group(1)
        m = re.search(r"name\s*:\s*'([^']+)'", line)
        if m:
            name = m.group(1)
        m = re.search(r"type\s*:\s*'([^']+)'", line)
        if m:
            typ = m.group(1)
        m = re.search(r"access\s*:\s*0x([0-9a-f]+)", line)
        if m and int(m.group(1), 16) & 0x100 and cls and name and typ:
            export = 'Java_' + cls.replace('_', '_1').replace('/', '_') + '_' + name.replace('_', '_1')
            out[export] = (typ, bool(int(m.group(1), 16) & 0x8))
    return out


def sig_types(sig):
    args, i = [], 1
    while sig[i] != ')':
        t = sig[i]
        if t == 'L':
            i = sig.index(';', i) + 1
            args.append('L')
        elif t == '[':
            while sig[i] == '[':
                i += 1
            if sig[i] == 'L':
                i = sig.index(';', i) + 1
            else:
                i += 1
            args.append('L')
        else:
            args.append(t)
            i += 1
    r = sig[i + 1]
    return args, ('L' if r in 'L[' else r)


def main(dex, exports, outp):
    return generate(parse_natives(dex), exports, outp)


def generate(natives, exports, outp, log=print):
    lines = ['#include "rt.h"', '#include "rt_jni.h"', '']
    missing = []
    for line in open(exports):
        name, addr = line.split()
        if name not in natives:
            missing.append(name)
            continue
        sig, is_static = natives[name]
        args, ret = sig_types(sig)
        params = ['JNIEnv *env', 'jobject self'] + ['%s a%d' % (CT[t], i) for i, t in enumerate(args)]
        body = ['  int mark; CPU *c = jni_enter(env, &mark);',
                '  uint32_t w[40]; int n = 0;',
                '  w[n++] = c->env_addr; w[n++] = jni_local(c, self);']
        for i, t in enumerate(args):
            if t in 'JD':
                body.append('  n = (n + 1) & ~1;')
                if t == 'J':
                    body.append('  w[n++] = (uint32_t)a%d; w[n++] = (uint32_t)((uint64_t)a%d >> 32);' % (i, i))
                else:
                    body.append('  { uint64_t u; memcpy(&u, &a%d, 8); w[n++] = (uint32_t)u; w[n++] = (uint32_t)(u >> 32); }' % i)
            elif t == 'F':
                body.append('  w[n++] = F2W(a%d);' % i)
            elif t == 'L':
                body.append('  w[n++] = jni_local(c, a%d);' % i)
            elif t == 'Z':
                body.append('  w[n++] = (uint32_t)(a%d ? 1 : 0);' % i)
            elif t in 'BS':
                body.append('  w[n++] = (uint32_t)(int32_t)a%d;' % i)
            else:
                body.append('  w[n++] = (uint32_t)a%d;' % i)
        body.append('  uint32_t r0 = rt_call(c, 0x%su, n, w); uint32_t r1 = c->r[1]; (void)r1; (void)r0;' % addr)
        if ret == 'V':
            body.append('  jni_leave(c, mark);')
        elif ret == 'L':
            body.append('  jobject res = jni_host(c, r0); jni_leave(c, mark); return res;')
        elif ret == 'J':
            body.append('  jni_leave(c, mark); return (jlong)(((uint64_t)r1 << 32) | r0);')
        elif ret == 'D':
            body.append('  jni_leave(c, mark); return W2D(r0, r1);')
        elif ret == 'F':
            body.append('  jni_leave(c, mark); return W2F(r0);')
        elif ret == 'Z':
            body.append('  jni_leave(c, mark); return (jboolean)(r0 & 0xff ? 1 : 0);')
        else:
            body.append('  jni_leave(c, mark); return (%s)r0;' % CT[ret])
        lines.append('JNIEXPORT %s JNICALL %s(%s) {' % (CT[ret], name, ', '.join(params)))
        lines += body
        lines.append('}')
        lines.append('')
    open(outp, 'w').write('\n'.join(lines))
    log('exports generated; missing signatures for: %s' % missing)
    return missing


if __name__ == '__main__':
    main(*sys.argv[1:])
