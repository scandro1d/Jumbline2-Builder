"""Jumbline 2 Builder: turns your own Jumbline 2 APK into a 64-bit APK
that runs on current Android phones.

GUI by default. Command line: builder.exe --cli <apk> [--abi arm64-v8a,x86_64] [--keep-ads] [--accept-ndk-license]"""
import os
import queue
import sys
import threading
import traceback

threading.stack_size(64 << 20)
sys.setrecursionlimit(20000)

import pipeline  # noqa: E402
from pipeline import ABIS, BuildError, toolchain  # noqa: E402

TITLE = 'Jumbline 2 Builder'
LICENSE_TEXT = (
    'The builder needs the Android NDK compiler, which is not included.\n\n'
    'It will download Android NDK %s (%d MB) directly from Google and keep only the parts it '
    'needs (about 250 MB) in the "toolchain" folder next to the builder.\n\n'
    'The NDK is covered by the Android Software Development Kit License Agreement:\n%s\n\n'
    'Do you accept that license and want to download it now?'
) % (toolchain.NDK_VERSION, toolchain.NDK_SIZE >> 20, toolchain.NDK_LICENSE_URL)


def find_default_apk():
    for d in (pipeline.BASE, os.getcwd()):
        try:
            for f in sorted(os.listdir(d)):
                if f.lower().endswith('.apk'):
                    return os.path.join(d, f)
        except OSError:
            pass
    return ''


# ------------------------------------------------------------ command line

def _attach_console():
    """builder.exe is a windowed app; print to the console it was started from."""
    if sys.platform != 'win32' or (sys.stdout and sys.stdout.isatty()):
        return
    import ctypes
    if ctypes.windll.kernel32.AttachConsole(-1):
        sys.stdout = open('CONOUT$', 'w', buffering=1)
        sys.stderr = sys.stdout


def cli(argv):
    if getattr(sys, 'frozen', False):
        _attach_console()
    args = argv[argv.index('--cli') + 1:]
    abis = ['arm64-v8a']
    accept = '--accept-ndk-license' in args
    apk = None
    i = 0
    while i < len(args):
        if args[i] == '--abi':
            abis = args[i + 1].split(',')
            i += 1
        elif not args[i].startswith('--'):
            apk = args[i]
        i += 1
    apk = apk or find_default_apk()
    if not apk:
        print('usage: builder --cli <Jumbline2.apk> [--abi arm64-v8a,x86_64] [--keep-ads] [--accept-ndk-license]')
        return 2
    try:
        pipeline.check_apk(apk)
        if not toolchain.find_ndk(pipeline.cache_dir()):
            if not accept:
                print(LICENSE_TEXT.replace('Do you accept', 'Pass --accept-ndk-license if you accept'))
                return 3
            toolchain.download_ndk(pipeline.cache_dir(), print,
                                   lambda d, n: print('\r  %3d%%' % (100 * d // n), end='', flush=True))
            print()
        out = pipeline.build(apk, abis, print, lambda s, f=None: s and print(s),
                             remove_ads='--keep-ads' not in args)
        print('Done:', out)
        return 0
    except BuildError as e:
        print('Error:', e)
        return 1


# ------------------------------------------------------------ GUI

def gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    if sys.platform == 'win32':
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    root.title(TITLE)
    root.minsize(640, 480)
    root.geometry('720x540')
    try:
        root.iconphoto(True, tk.PhotoImage(file=pipeline.res('assets', 'builder.png')).subsample(8))
    except tk.TclError:
        pass

    frm = ttk.Frame(root, padding=14)
    frm.pack(fill='both', expand=True)
    frm.columnconfigure(1, weight=1)
    frm.rowconfigure(6, weight=1)

    ttk.Label(frm, text=TITLE, font=('Segoe UI', 15, 'bold')).grid(row=0, column=0, columnspan=3, sticky='w')
    ttk.Label(frm, text='Choose your own Jumbline 2 APK. The builder recompiles it into a 64-bit '
                        'version that installs on current phones.', wraplength=580).grid(
        row=1, column=0, columnspan=3, sticky='w', pady=(2, 12))

    ttk.Label(frm, text='Your APK:').grid(row=2, column=0, sticky='w')
    apk_var = tk.StringVar(value=(sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].lower().endswith('.apk')
                                  else find_default_apk()))
    ttk.Entry(frm, textvariable=apk_var).grid(row=2, column=1, sticky='ew', padx=6)

    def browse():
        p = filedialog.askopenfilename(title='Choose Jumbline 2 APK', filetypes=[('Android app', '*.apk')])
        if p:
            apk_var.set(os.path.normpath(p))
    browse_btn = ttk.Button(frm, text='Browse...', command=browse)
    browse_btn.grid(row=2, column=2)

    abi_frame = ttk.Frame(frm)
    abi_frame.grid(row=3, column=0, columnspan=3, sticky='w', pady=(10, 0))
    ttk.Label(abi_frame, text='Build for:').pack(side='left')
    abi_vars = {}
    for abi, label in ABIS.items():
        v = tk.BooleanVar(value=(abi == 'arm64-v8a'))
        abi_vars[abi] = v
        ttk.Checkbutton(abi_frame, text=label, variable=v).pack(side='left', padx=(10, 0))

    ads_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(abi_frame, text='Remove ads & promo buttons', variable=ads_var).pack(side='left', padx=(24, 0))

    btns = ttk.Frame(frm)
    btns.grid(row=4, column=0, columnspan=3, sticky='ew', pady=10)
    build_btn = ttk.Button(btns, text='Build')
    build_btn.pack(side='left')
    open_btn = ttk.Button(btns, text='Open output folder', state='disabled',
                          command=lambda: os.startfile(os.path.join(pipeline.BASE, 'output')))
    open_btn.pack(side='left', padx=8)
    status = ttk.Label(btns, text='')
    status.pack(side='left', padx=8)

    bar = ttk.Progressbar(frm, mode='determinate', maximum=1000)
    bar.grid(row=5, column=0, columnspan=3, sticky='ew')

    logbox = tk.Text(frm, height=14, wrap='word', state='disabled', font=('Consolas', 9))
    logbox.grid(row=6, column=0, columnspan=3, sticky='nsew', pady=(10, 0))
    sb = ttk.Scrollbar(frm, orient='vertical', command=logbox.yview)
    sb.grid(row=6, column=3, sticky='ns', pady=(10, 0))
    logbox['yscrollcommand'] = sb.set

    q = queue.Queue()

    def pump():
        try:
            while True:
                kind, a, b = q.get_nowait()
                if kind == 'log':
                    logbox.configure(state='normal')
                    logbox.insert('end', a + '\n')
                    logbox.see('end')
                    logbox.configure(state='disabled')
                elif kind == 'stage':
                    if a:
                        status.configure(text=a)
                    if b is None:
                        if a:
                            bar.configure(mode='indeterminate')
                            bar.start(12)
                    else:
                        bar.stop()
                        bar.configure(mode='determinate', value=int(b * 1000))
                elif kind == 'done':
                    bar.stop()
                    bar.configure(mode='determinate', value=1000 if a else 0)
                    build_btn.configure(state='normal')
                    browse_btn.configure(state='normal')
                    if a:
                        status.configure(text='Done!')
                        open_btn.configure(state='normal')
                        messagebox.showinfo(TITLE, 'Finished!\n\n%s\n\nCopy it to your phone and tap it '
                                                   'to install.' % a)
                    else:
                        status.configure(text='Failed')
                        messagebox.showerror(TITLE, b)
        except queue.Empty:
            pass
        root.after(100, pump)

    def log(s):
        q.put(('log', s, None))

    def stage(name, frac=None):
        q.put(('stage', name, frac))

    def worker(apk, abis, need_ndk, remove_ads):
        try:
            if need_ndk:
                stage('Downloading Android NDK...', 0.0)
                toolchain.download_ndk(pipeline.cache_dir(), log, lambda d, n: stage(None, d / n))
            out = pipeline.build(apk, abis, log, stage, remove_ads=remove_ads)
            log('Done: ' + out)
            q.put(('done', out, None))
        except BuildError as e:
            log('Error: %s' % e)
            q.put(('done', None, str(e)))
        except Exception as e:  # unexpected: show details
            log(traceback.format_exc())
            q.put(('done', None, 'Build failed: %s\n\nSee the log for details.' % e))

    def start():
        apk = apk_var.get().strip().strip('"')
        abis = [a for a, v in abi_vars.items() if v.get()]
        if not abis:
            messagebox.showwarning(TITLE, 'Choose at least one target.')
            return
        if not apk or not os.path.isfile(apk):
            messagebox.showwarning(TITLE, 'Choose your Jumbline 2 APK file first.')
            return
        try:
            pipeline.check_apk(apk)
        except BuildError as e:
            messagebox.showerror(TITLE, str(e))
            return
        need_ndk = not toolchain.find_ndk(pipeline.cache_dir())
        if need_ndk and not messagebox.askyesno(TITLE, LICENSE_TEXT):
            return
        build_btn.configure(state='disabled')
        browse_btn.configure(state='disabled')
        open_btn.configure(state='disabled')
        logbox.configure(state='normal')
        logbox.delete('1.0', 'end')
        logbox.configure(state='disabled')
        threading.Thread(target=worker, args=(apk, abis, need_ndk, ads_var.get()), daemon=True).start()

    build_btn.configure(command=start)
    root.after(100, pump)
    root.mainloop()


if __name__ == '__main__':
    if '--cli' in sys.argv:
        sys.exit(cli(sys.argv))
    gui()
