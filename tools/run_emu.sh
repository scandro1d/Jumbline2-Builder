#!/usr/bin/env bash
# Install the rebuilt APK on the running emulator, launch it, and show the
# recompiler's log lines plus any crash. Usage: tools/run_emu.sh [seconds]
ADB=/c/Android/Sdk/platform-tools/adb.exe
APK="$(dirname "$0")/../build/apk/Jumbline2-64bit.apk"
PKG=com.brainium.jumbline2free
$ADB shell am force-stop $PKG
$ADB install -r "$APK" | tail -1
$ADB logcat -c
$ADB shell monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
sleep "${1:-15}"
$ADB logcat -d | grep -E "J2Recomp|F DEBUG .*#[0-9][0-9] |F libc|AndroidRuntime: (FATAL|java|Caused|\s+at )" | grep -v "crash_dump" | head -${LINES_MAX:-80}
echo "pid: $($ADB shell pidof $PKG)"
