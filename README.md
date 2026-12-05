# Jumbline 2 Builder (64-bit static recompilation)

Jumbline 2 only shipped a 32-bit ARM game engine (`lib/armeabi/libJumbline2Lib.so`), so it can't
install or run on 64-bit-only phones like the Galaxy S25 or on Android 15+.

This project statically recompiles that 32-bit ARM/Thumb engine into portable C, compiles it for
`arm64-v8a` (phones) and `x86_64` (emulators), and repackages the APK. **No game code or assets are
included in this repository or in the releases.** Users supply their own APK, and the builder does
the recompilation on their PC.

## For players

Download `Jumbline2-Builder-vX.Y.zip` from the Releases page, unzip it, run `builder.exe`, pick your
APK, and click **Build**. `README.txt` inside the zip has the full instructions.

Supported input: **Jumbline 2 Free 2.1.2.30** (`com.brainium.jumbline2free`).

By default the build removes ads and hides the Upgrade/Facebook/Twitter/Remove Ads buttons
(`NO_AD_OVERRIDES` in `tools/translate.py`); pass `--keep-ads` or untick the checkbox to keep them.

## How it works

| Step | Code |
| --- | --- |
| ELF loading, relocations, PLT, exception tables | `tools/image.py` |
| Function discovery (recursive descent, jump tables, noreturn analysis) | `tools/cfg.py` |
| ARM/Thumb instruction semantics emitted as C | `tools/armsem.py` |
| Whole-library translation to C | `tools/translate.py` |
| Guest runtime: memory, threads, libc, soft-float, exceptions, JNI bridge, GLES | `runtime/` |
| JNI export trampolines from the APK's dex | `tools/dex.py`, `tools/gen_exports.py` |
| NDK download/compile | `tools/toolchain.py` |
| APK rebuild, icon swap, zipalign, APK Signature Scheme v2 (pure Python) | `tools/apkpack.py` |
| Builder GUI / CLI | `builder/` |

The guest runs in a 4 GB reserved address space, with 32-bit pointers kept as offsets. Imports from
bionic, liblog, libz, GLES and JNI are bridged by host thunks.

## Building the builder from source

Requirements: Windows, Python 3.12+.

```
pip install capstone pyelftools pillow cryptography pyinstaller
python builder/builder.py --cli path\to\Jumbline2.apk --abi arm64-v8a,x86_64   # run from source
python tools/make_release.py 1.0                                               # builds release/Jumbline2-Builder-v1.0.zip
```

## License

The code in this repository is released under the [MIT License](LICENSE). It does not cover the game
itself, which belongs to its owner.

## Legal

This is an unofficial fan project, not affiliated with or endorsed by Brainium Studios. Jumbline is
a trademark of its owner. Use it only with an APK you are entitled to use. The Android NDK is
downloaded from Google only after the user accepts its license.
