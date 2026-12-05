JUMBLINE 2 BUILDER
==================

Jumbline 2 only shipped a 32-bit game engine, so it no longer installs on
current phones (Galaxy S25 and other 64-bit-only devices, Android 15+).

This builder takes YOUR OWN copy of the Jumbline 2 APK and recompiles the
game engine into native 64-bit code on your PC. You get a new APK that
installs and runs on modern phones.

No game code or game files are included here. You must provide the APK.


WHAT YOU NEED
-------------
- A Windows 10 or 11 PC (64-bit)
- About 1.5 GB of free disk space
- An internet connection the first time (see "First run" below)
- Your Jumbline 2 APK. Supported version: Jumbline 2 Free 2.1.2.30
  (package com.brainium.jumbline2free). The builder checks the version
  and tells you if yours is not supported.


HOW TO USE
----------
1. Unzip this folder somewhere you can write to, e.g. your Desktop or
   Documents. (Not inside "Program Files".)
2. Optional: put your APK in the same folder; the builder finds it
   automatically.
3. Double-click builder.exe.
4. Click "Browse..." and pick your Jumbline 2 APK (if it isn't filled in).
5. Leave "Phone (64-bit ARM)" ticked. Tick "Emulator (x86_64)" only if
   you also want to run it in an Android emulator on a PC.
6. Click "Build". It takes about 3-5 minutes.
7. The finished APK is saved as   output\jumbline2.apk


FIRST RUN: COMPILER DOWNLOAD
----------------------------
The builder needs Google's Android NDK compiler, which can't be included
here. The first time you build, it asks to download Android NDK r27c
(745 MB) directly from Google (dl.google.com). It keeps only the parts it
needs (about 250 MB) in the "toolchain" folder. Later builds don't need to
download anything.

The NDK is covered by the Android Software Development Kit License
Agreement: https://developer.android.com/studio/terms
The builder only downloads it after you accept.

If you already have the Android NDK installed (Android Studio), the
builder finds and uses it instead.


INSTALLING ON YOUR PHONE
------------------------
1. If the old Jumbline 2 is still on the phone, uninstall it first.
2. Copy output\jumbline2.apk to the phone (USB cable, Google Drive,
   Quick Share, email...).
3. Tap the file on the phone to install it. Allow installing from that app
   if Android asks.
4. If Play Protect warns about an unknown app, choose to install anyway.
   (It is signed with your own personal key, not the original publisher's.)
5. On Samsung phones, Auto Blocker (Settings > Security and privacy) blocks
   installing apps from files. Turn it off to install, then on again.


ADS
---
By default the builder removes the game's ads (interstitials between
levels, banners) and hides the Upgrade, Facebook, Twitter and "Remove Ads"
buttons. Untick "Remove ads & promo buttons" (or use --keep-ads on the
command line) to build the game unchanged.


KEEP signing-key.pem SAFE
-------------------------
The first build creates signing-key.pem next to builder.exe. It is your
personal key for signing the APK. Android only installs a new build over
an old one (keeping your progress) if both builds were signed with the
same key. So:
- keep this file if you might rebuild later
- don't share it with anyone


WINDOWS WARNINGS
----------------
builder.exe isn't code-signed, so Windows SmartScreen may say
"Windows protected your PC". Click "More info" > "Run anyway".
Some antivirus programs also flag packed Python programs by mistake.


KNOWN LIMITATIONS
-----------------
- Online features (Facebook, Twitter, leaderboards, "More..." page)
  relied on services that have shut down and may not work.
- Only the version listed above is supported.


COMMAND LINE
------------
  builder.exe --cli <your.apk> [--abi arm64-v8a,x86_64] [--keep-ads]
              [--accept-ndk-license]


LEGAL
-----
This is an unofficial fan project. It is not affiliated with or endorsed
by Brainium Studios. Jumbline is a trademark of its owner. Use it only
with an APK you are entitled to use.

The builder's own code is MIT licensed (LICENSE.txt). It does not cover
the game itself.

builder.exe includes open-source software; see the "licenses" folder:
Python, Tcl/Tk, Capstone, pyelftools, Pillow, cryptography, cffi,
pycparser, and the PyInstaller bootloader.
