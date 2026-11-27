"""Compile the recompiled library with the Android NDK.

Usage: python build.py [abi ...]   (default: arm64-v8a x86_64)
Options via env: OPT (default -O2), TRACE=1 enables PCMARK tracing."""
import concurrent.futures as cf
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SDK = os.environ.get('ANDROID_SDK', r'C:\Android\Sdk')
NDK = os.path.join(SDK, 'ndk', '27.2.12479018')
BIN = os.path.join(NDK, 'toolchains', 'llvm', 'prebuilt', 'windows-x86_64', 'bin')
CLANG = os.path.join(BIN, 'clang.exe')
TRIPLES = {'arm64-v8a': 'aarch64-linux-android24', 'x86_64': 'x86_64-linux-android24'}
GEN = os.path.join(ROOT, 'build', 'gen')
RT = os.path.join(ROOT, 'runtime')


def sources():
    srcs = [os.path.join(RT, f) for f in sorted(os.listdir(RT)) if f.endswith('.c')]
    srcs += [os.path.join(GEN, f) for f in sorted(os.listdir(GEN)) if f.endswith('.c')]
    return srcs


def compile_one(args):
    triple, src, obj, opt, trace = args
    if os.path.exists(obj) and os.path.getmtime(obj) > max(
            os.path.getmtime(src), *(os.path.getmtime(os.path.join(RT, h)) for h in os.listdir(RT) if h.endswith('.h'))):
        return obj, None
    cmd = [CLANG, '--target=' + triple, '-c', src, '-o', obj, opt, '-fPIC',
           '-fno-strict-aliasing', '-fvisibility=hidden', '-w', '-I', RT, '-I', GEN]
    if trace:
        cmd.append('-DRECOMP_TRACE')
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        return obj, r.stderr[-4000:]
    return obj, None


def build(abi, opt, trace):
    triple = TRIPLES[abi]
    odir = os.path.join(ROOT, 'build', 'obj', abi + ('-trace' if trace else ''))
    os.makedirs(odir, exist_ok=True)
    jobs = []
    for s in sources():
        o = os.path.join(odir, os.path.basename(s) + '.o')
        jobs.append((triple, s, o, opt, trace))
    # image blob
    asm = os.path.join(odir, 'image.S')
    with open(asm, 'w') as f:
        f.write('.section .rodata\n.balign 16\n.global g_image_data\n.hidden g_image_data\n'
                'g_image_data:\n.incbin "%s"\n' % os.path.join(GEN, 'image.bin').replace('\\', '/'))
    jobs.append((triple, asm, asm + '.o', opt, trace))
    objs, errs = [], []
    with cf.ThreadPoolExecutor(max_workers=os.cpu_count()) as ex:
        for obj, err in ex.map(compile_one, jobs):
            objs.append(obj)
            if err:
                errs.append((obj, err))
    for o, e in errs:
        print('ERROR', o)
        print(e)
    if errs:
        sys.exit(1)
    out_dir = os.path.join(ROOT, 'build', 'lib', abi + ('-trace' if trace else ''))
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, 'libJumbline2Lib.so')
    cmd = [CLANG, '--target=' + triple, '-shared', '-o', out] + objs + [
        '-lGLESv1_CM', '-llog', '-lz', '-lm', '-ldl', '-Wl,--gc-sections', '-Wl,-z,max-page-size=16384',
        '-static-libstdc++']
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-6000:])
        sys.exit(1)
    print('built', out, os.path.getsize(out))


if __name__ == '__main__':
    abis = sys.argv[1:] or ['arm64-v8a', 'x86_64']
    opt = os.environ.get('OPT', '-O2')
    trace = os.environ.get('TRACE') == '1'
    for a in abis:
        build(a, opt, trace)
