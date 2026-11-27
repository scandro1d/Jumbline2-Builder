"""Find or download the Android NDK compiler, and compile the recompiled code."""
import concurrent.futures as cf
import glob
import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile

NDK_VERSION = 'r27c'
NDK_URL = 'https://dl.google.com/android/repository/android-ndk-r27c-windows.zip'
NDK_SHA1 = 'ac5f7762764b1f15341094e148ad4f847d050c38'
NDK_SIZE = 781511249
NDK_LICENSE_URL = 'https://developer.android.com/studio/terms'
PREBUILT = 'toolchains/llvm/prebuilt/windows-x86_64'
API = 24
TRIPLES = {'arm64-v8a': 'aarch64-linux-android', 'x86_64': 'x86_64-linux-android'}
NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0


def _valid(ndk):
    pb = os.path.join(ndk, PREBUILT)
    return (os.path.isfile(os.path.join(pb, 'bin', 'clang.exe')) and
            all(os.path.isdir(os.path.join(pb, 'sysroot', 'usr', 'lib', t, str(API))) for t in TRIPLES.values()))


def find_ndk(cache_dir):
    """Return an NDK root that can build for API 24 on both ABIs, or None."""
    cands = [os.path.join(cache_dir, 'ndk')]
    for v in ('ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT', 'ANDROID_NDK'):
        if os.environ.get(v):
            cands.append(os.environ[v])
    sdks = [os.environ.get(v) for v in ('ANDROID_HOME', 'ANDROID_SDK_ROOT', 'ANDROID_SDK')]
    sdks += [os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Android', 'Sdk'), r'C:\Android\Sdk']
    for s in sdks:
        if s:
            cands += sorted(glob.glob(os.path.join(s, 'ndk', '*')), reverse=True)
            cands.append(os.path.join(s, 'ndk-bundle'))
    for c in cands:
        if c and _valid(c):
            return c
    return None


def _wanted(rel):
    """Which files of the NDK zip the builder keeps (about 600 MB unpacked)."""
    if not rel.startswith(PREBUILT + '/'):
        return False
    r = rel[len(PREBUILT) + 1:]
    if r.startswith('bin/'):
        b = r[4:]
        return b in ('clang.exe', 'ld.lld.exe', 'lld.exe') or (b.endswith('.dll') and 'lldb' not in b)
    if r.startswith('lib/clang/'):
        parts = r.split('/')  # lib clang <ver> <kind> ...
        if len(parts) > 4 and parts[3] == 'include':
            return True
        if len(parts) == 6 and parts[3:5] == ['lib', 'linux']:
            return parts[5].startswith('libclang_rt.builtins-') and \
                any(a in parts[5] for a in ('aarch64', 'x86_64'))
        if len(parts) == 7 and parts[3:5] == ['lib', 'linux'] and parts[5] in ('aarch64', 'x86_64'):
            return parts[6] in ('libunwind.a', 'libatomic.a')
        return False
    if r.startswith('sysroot/usr/include/'):
        return True
    for t in TRIPLES.values():
        p = 'sysroot/usr/lib/%s/' % t
        if r.startswith(p):
            rest = r[len(p):]
            return '/' not in rest or rest.startswith('%d/' % API)
    return False


def download_ndk(cache_dir, log=print, progress=None):
    """Download the official NDK zip from Google and unpack the compiler parts."""
    os.makedirs(cache_dir, exist_ok=True)
    zpath = os.path.join(cache_dir, 'android-ndk-%s-windows.zip' % NDK_VERSION)
    if not (os.path.exists(zpath) and os.path.getsize(zpath) == NDK_SIZE):
        log('downloading Android NDK %s from Google (%d MB)...' % (NDK_VERSION, NDK_SIZE >> 20))
        part = zpath + '.part'
        have = os.path.getsize(part) if os.path.exists(part) else 0
        req = urllib.request.Request(NDK_URL, headers={'User-Agent': 'jumbline2-builder'})
        if have:
            req.add_header('Range', 'bytes=%d-' % have)
        with urllib.request.urlopen(req, timeout=60) as r:
            if have and r.status != 206:
                have = 0
            with open(part, 'ab' if have else 'wb') as f:
                done = have
                while True:
                    b = r.read(1 << 20)
                    if not b:
                        break
                    f.write(b)
                    done += len(b)
                    if progress:
                        progress(done, NDK_SIZE)
        os.replace(part, zpath)
    log('verifying download...')
    h = hashlib.sha1()
    with open(zpath, 'rb') as f:
        for b in iter(lambda: f.read(1 << 22), b''):
            h.update(b)
    if h.hexdigest() != NDK_SHA1:
        os.remove(zpath)
        raise RuntimeError('NDK download is corrupt (checksum mismatch); please run the build again')
    log('unpacking compiler...')
    dest = os.path.join(cache_dir, 'ndk')
    tmp = dest + '.tmp'
    shutil.rmtree(tmp, ignore_errors=True)
    with zipfile.ZipFile(zpath) as z:
        members = [m for m in z.infolist() if not m.is_dir()]
        top = members[0].filename.split('/')[0] + '/'
        keep = [m for m in members if _wanted(m.filename[len(top):])]
        for i, m in enumerate(keep):
            out = os.path.join(tmp, *m.filename[len(top):].split('/'))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with z.open(m) as src, open(out, 'wb') as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            if progress and i % 200 == 0:
                progress(i, len(keep))
    shutil.rmtree(dest, ignore_errors=True)
    os.replace(tmp, dest)
    os.remove(zpath)
    if not _valid(dest):
        raise RuntimeError('unpacked NDK is incomplete')
    return dest


def compile_lib(ndk, abi, srcs, incs, image_bin, workdir, out_so, log=print, progress=None, opt='-O2'):
    clang = os.path.join(ndk, PREBUILT, 'bin', 'clang.exe')
    target = '--target=%s%d' % (TRIPLES[abi], API)
    odir = os.path.join(workdir, 'obj', abi)
    os.makedirs(odir, exist_ok=True)
    asm = os.path.join(odir, 'image.S')
    with open(asm, 'w') as f:
        f.write('.section .rodata\n.balign 16\n.global g_image_data\n.hidden g_image_data\n'
                'g_image_data:\n.incbin "%s"\n' % image_bin.replace('\\', '/'))
    jobs = [(s, os.path.join(odir, os.path.basename(s) + '.o')) for s in srcs] + [(asm, asm + '.o')]
    inc = sum((['-I', i] for i in incs), [])

    def one(job):
        src, obj = job
        cmd = [clang, target, '-c', src, '-o', obj, opt, '-fPIC', '-fno-strict-aliasing',
               '-fvisibility=hidden', '-w'] + inc
        r = subprocess.run(cmd, capture_output=True, text=True, creationflags=NO_WINDOW)
        return src, r.returncode, r.stderr

    errs, done = [], 0
    with cf.ThreadPoolExecutor(max_workers=max(1, os.cpu_count() or 2)) as ex:
        for src, rc, err in ex.map(one, jobs):
            done += 1
            if progress:
                progress(done, len(jobs))
            if rc:
                errs.append('%s:\n%s' % (os.path.basename(src), err[-3000:]))
    if errs:
        raise RuntimeError('compile failed:\n' + '\n'.join(errs))
    os.makedirs(os.path.dirname(out_so), exist_ok=True)
    cmd = [clang, target, '-shared', '-o', out_so] + [o for _, o in jobs] + [
        '-lGLESv1_CM', '-llog', '-lz', '-lm', '-ldl', '-Wl,--gc-sections', '-Wl,-z,max-page-size=16384']
    r = subprocess.run(cmd, capture_output=True, text=True, creationflags=NO_WINDOW)
    if r.returncode:
        raise RuntimeError('link failed:\n' + r.stderr[-4000:])
    log('built %s library (%.1f MB)' % (abi, os.path.getsize(out_so) / 1e6))
    return out_so
