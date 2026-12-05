"""Build steps shared by the GUI and the command line."""
import contextlib
import glob
import hashlib
import io
import os
import shutil
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    RES = sys._MEIPASS
    BASE = os.path.dirname(sys.executable)
else:
    RES = os.path.dirname(HERE)
    BASE = HERE
    sys.path.insert(0, os.path.join(RES, 'tools'))

import apkpack      # noqa: E402
import dex         # noqa: E402
import gen_exports  # noqa: E402
import toolchain   # noqa: E402

LIB = 'lib/armeabi/libJumbline2Lib.so'
SUPPORTED = {
    '7ad05fdfaa6f72f64683f4572e39c4226de0ed1ba821683a514ec7b52a63bf50': 'Jumbline 2 Free 2.1.2.30',
}
ABIS = {'arm64-v8a': 'Phone (64-bit ARM)', 'x86_64': 'Emulator (x86_64)'}
OUTPUT_NAME = 'jumbline2.apk'


class BuildError(Exception):
    pass


def res(*p):
    return os.path.join(RES, *p)


def cache_dir():
    return os.path.join(BASE, 'toolchain')


def check_apk(path):
    """Return a short description of the APK, or raise BuildError."""
    try:
        z = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile):
        raise BuildError('%s is not a readable APK file.' % os.path.basename(path))
    with z:
        names = set(z.namelist())
        if LIB not in names:
            if any(n.startswith('lib/arm64-v8a/libJumbline2Lib') for n in names):
                raise BuildError('This APK is already 64-bit. Choose the original Jumbline 2 APK.')
            raise BuildError("This doesn't look like a Jumbline 2 APK (no %s inside)." % LIB)
        h = hashlib.sha256(z.read(LIB)).hexdigest()
        if h not in SUPPORTED:
            info = apkpack.manifest_info(z.read('AndroidManifest.xml'))
            ver = info.get(('manifest', 'versionName'), '?')
            raise BuildError('This Jumbline 2 version (%s) is not supported. Supported: %s.'
                             % (ver, ', '.join(SUPPORTED.values())))
        return SUPPORTED[h]


class _LogWriter(io.TextIOBase):
    def __init__(self, log):
        self.log, self.buf = log, ''

    def write(self, s):
        self.buf += s
        while '\n' in self.buf:
            line, self.buf = self.buf.split('\n', 1)
            if line.strip():
                self.log(line.rstrip())
        return len(s)


def build(apk, abis, log=print, stage=lambda name, frac=None: None, keep_work=False, remove_ads=True):
    """Run the whole build. Returns the output APK path."""
    import translate  # heavy import (capstone)
    desc = check_apk(apk)
    log('Input: %s (%s)' % (os.path.basename(apk), desc))
    log('Ads: %s' % ('removed' if remove_ads else 'kept'))
    ndk = toolchain.find_ndk(cache_dir())
    if not ndk:
        raise BuildError('Android NDK not found.')
    log('Compiler: ' + ndk)

    work = os.path.join(BASE, 'work')
    shutil.rmtree(work, ignore_errors=True)
    gen = os.path.join(work, 'gen')
    os.makedirs(gen)
    so = os.path.join(work, 'libJumbline2Lib.so')
    with zipfile.ZipFile(apk) as z:
        open(so, 'wb').write(z.read(LIB))
        natives = dex.natives_from_apk(z)

    stage('Translating ARM code to C (takes a few minutes)...')
    if log is print:
        real = sys.stdout
        log = lambda s: print(s, file=real, flush=True)  # noqa: E731
    with contextlib.redirect_stdout(_LogWriter(log)):
        t = translate.Translator(so, remove_ads=remove_ads)
        t.write(gen)
    if t.stats.get('unsupported'):
        raise BuildError('translation hit %d unsupported instructions' % t.stats['unsupported'])
    missing = gen_exports.generate(natives, os.path.join(gen, 'gen_jni_exports.txt'),
                                   os.path.join(gen, 'gen_exports.c'), log)
    if missing:
        raise BuildError('missing Java signatures for: %s' % ', '.join(missing))

    rt = res('runtime')
    srcs = sorted(glob.glob(os.path.join(rt, '*.c'))) + sorted(glob.glob(os.path.join(gen, '*.c')))
    libs = {}
    for abi in abis:
        stage('Compiling for %s...' % ABIS[abi], 0.0)
        libs[abi] = toolchain.compile_lib(
            ndk, abi, srcs, [rt, gen], os.path.join(gen, 'image.bin'), work,
            os.path.join(work, 'lib', abi, 'libJumbline2Lib.so'), log,
            progress=lambda d, n: stage(None, d / n))

    stage('Packaging and signing the APK...')
    out_dir = os.path.join(BASE, 'output')
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, OUTPUT_NAME)
    apkpack.build_apk(apk, libs, out, os.path.join(BASE, 'signing-key.pem'),
                      icon=res('assets', 'jumbline2.png'), log=log)
    if not keep_work:
        shutil.rmtree(work, ignore_errors=True)
    return out
