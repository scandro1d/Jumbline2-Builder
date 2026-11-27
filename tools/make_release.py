"""Build builder.exe and the release zip.

Usage: python tools/make_release.py [version]      (default 1.0)
Output: release/Jumbline2-Builder-v<version>.zip"""
import os
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(version='1.0'):
    subprocess.check_call([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean',
                           '--distpath', os.path.join(ROOT, 'dist'),
                           '--workpath', os.path.join(ROOT, 'build', 'pyi'),
                           os.path.join(ROOT, 'builder', 'builder.spec')])
    name = 'Jumbline2-Builder'
    files = {name + '/builder.exe': os.path.join(ROOT, 'dist', 'builder.exe'),
             name + '/README.txt': os.path.join(ROOT, 'release_src', 'README.txt'),
             name + '/LICENSE.txt': os.path.join(ROOT, 'LICENSE')}
    lic = os.path.join(ROOT, 'release_src', 'licenses')
    for f in sorted(os.listdir(lic)):
        files['%s/licenses/%s' % (name, f)] = os.path.join(lic, f)
    out_dir = os.path.join(ROOT, 'release')
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, '%s-v%s.zip' % (name, version))
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for arc, src in files.items():
            if arc.endswith(('.pem', '.apk', '.so')):
                raise SystemExit('refusing to package ' + arc)
            z.write(src, arc)
    print('wrote', out, '%.1f MB' % (os.path.getsize(out) / 1e6))
    for i in zipfile.ZipFile(out).infolist():
        print('  %10d  %s' % (i.file_size, i.filename))


if __name__ == '__main__':
    main(*sys.argv[1:])
