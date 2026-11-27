"""Rebuild the APK with the recompiled 64-bit libraries.

- replaces lib/armeabi with lib/arm64-v8a and lib/x86_64
- raises targetSdkVersion 21 -> 24 (Android 15 refuses to install < 24)
- zipaligns and signs with a local key (build/jumbline2.keystore)

Usage: python package.py [--keep-target-sdk] [--trace]"""
import os
import struct
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SDK = os.environ.get('ANDROID_SDK', r'C:\Android\Sdk')
BT = os.path.join(SDK, 'build-tools', '35.0.0')
JDK = os.environ.get('JAVA_HOME', r'C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot')
ORIG = os.path.join(ROOT, 'original', 'Jumbline2.apk')
OUT_DIR = os.path.join(ROOT, 'build', 'apk')
KEYSTORE = os.path.join(ROOT, 'build', 'jumbline2.keystore')
NEW_TARGET_SDK = 24


def patch_target_sdk(axml, new):
    d = bytearray(axml)
    u16 = lambda o: struct.unpack_from('<H', d, o)[0]
    u32 = lambda o: struct.unpack_from('<I', d, o)[0]
    o, strs = 8, []
    patched = False
    while o < len(d):
        t, h, sz = u16(o), u16(o + 2), u32(o + 4)
        if t == 1:
            n, flags, ss = u32(o + 8), u32(o + 16), u32(o + 20)
            utf8 = flags & 0x100
            for i in range(n):
                p = o + ss + u32(o + h + i * 4)
                if utf8:
                    l = d[p]; p += 2 if l & 0x80 else 1
                    l = d[p]
                    if l & 0x80:
                        l = ((l & 0x7f) << 8) | d[p + 1]; p += 1
                    p += 1
                    strs.append(bytes(d[p:p + l]).decode('utf8', 'replace'))
                else:
                    l = u16(p)
                    strs.append(bytes(d[p + 2:p + 2 + l * 2]).decode('utf16'))
        elif t == 0x102:
            name = strs[u32(o + 20)]
            ac, ao = u16(o + 28), o + 16 + u16(o + 24)
            if name == 'uses-sdk':
                for i in range(ac):
                    a = ao + i * 20
                    if strs[u32(a + 4)] == 'targetSdkVersion':
                        old = u32(a + 16)
                        struct.pack_into('<I', d, a + 16, new)
                        print('targetSdkVersion %d -> %d' % (old, new))
                        patched = True
        o += sz
    if not patched:
        raise SystemExit('targetSdkVersion not found')
    return bytes(d)


def ensure_key():
    if os.path.exists(KEYSTORE):
        return
    subprocess.check_call([os.path.join(JDK, 'bin', 'keytool.exe'), '-genkeypair', '-keystore', KEYSTORE,
                           '-storepass', 'jumbline2', '-keypass', 'jumbline2', '-alias', 'jumbline2',
                           '-keyalg', 'RSA', '-keysize', '2048', '-validity', '20000',
                           '-dname', 'CN=Jumbline2 Recomp, O=Personal'])


def main():
    keep = '--keep-target-sdk' in sys.argv
    trace = '--trace' in sys.argv
    os.makedirs(OUT_DIR, exist_ok=True)
    unsigned = os.path.join(OUT_DIR, 'unsigned.apk')
    zin = zipfile.ZipFile(ORIG)
    with zipfile.ZipFile(unsigned, 'w') as zout:
        for info in zin.infolist():
            n = info.filename
            if n.startswith('META-INF/') or n.startswith('lib/'):
                continue
            data = zin.read(n)
            if n == 'AndroidManifest.xml' and not keep:
                data = patch_target_sdk(data, NEW_TARGET_SDK)
            zi = zipfile.ZipInfo(n, date_time=(2016, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED if n == 'resources.arsc' else info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)
        for abi in ('arm64-v8a', 'x86_64'):
            src = os.path.join(ROOT, 'build', 'lib', abi + ('-trace' if trace else ''), 'libJumbline2Lib.so')
            if not os.path.exists(src):
                print('missing', src)
                continue
            zi = zipfile.ZipInfo('lib/%s/libJumbline2Lib.so' % abi, date_time=(2016, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, open(src, 'rb').read())
    aligned = os.path.join(OUT_DIR, 'aligned.apk')
    subprocess.check_call([os.path.join(BT, 'zipalign.exe'), '-f', '-p', '4', unsigned, aligned])
    ensure_key()
    final = os.path.join(OUT_DIR, 'Jumbline2-64bit%s.apk' % ('-trace' if trace else ''))
    env = dict(os.environ, JAVA_HOME=JDK, PATH=os.path.join(JDK, 'bin') + os.pathsep + os.environ['PATH'])
    subprocess.check_call(['cmd', '/c', os.path.join(BT, 'apksigner.bat'), 'sign', '--ks', KEYSTORE,
                           '--ks-pass', 'pass:jumbline2', '--out', final, aligned], env=env)
    print('wrote', final, os.path.getsize(final))


if __name__ == '__main__':
    main()
