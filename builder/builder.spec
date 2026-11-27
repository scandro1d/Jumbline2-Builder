# PyInstaller spec for builder.exe:  python -m PyInstaller builder/builder.spec
import glob
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, '..'))

datas = [(f, 'runtime') for f in glob.glob(os.path.join(ROOT, 'runtime', '*.[ch]'))]
datas += [(os.path.join(ROOT, 'assets', 'jumbline2.png'), 'assets'),
          (os.path.join(ROOT, 'assets', 'builder.png'), 'assets')]

a = Analysis(
    [os.path.join(SPECPATH, 'builder.py')],
    pathex=[SPECPATH, os.path.join(ROOT, 'tools')],
    datas=datas,
    hiddenimports=['translate', 'cfg', 'image', 'armsem', 'dex', 'gen_exports', 'apkpack', 'toolchain',
                   'capstone', 'elftools', 'PIL.PngImagePlugin'],
    excludes=['numpy', 'matplotlib', 'pandas', 'scipy', 'IPython', 'pytest'],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name='builder',
    icon=os.path.join(ROOT, 'assets', 'builder.ico'),
    console=False,
    upx=False,
    version=None,
)
