#!/usr/bin/env bash
# Build the static aarch64 timer engine with the Android NDK sysroot.
# Usage: ./build-timer.sh [output]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/timer}"
NDK="${ANDROID_NDK:-/mnt/d/toolchain/android-sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64}"
SYS="$NDK/sysroot"
CC="${CC:-clang}"
CLANG_DIR="$NDK/lib/clang/19"

if [ ! -d "$SYS" ]; then
    echo "NDK sysroot not found: $SYS" >&2
    echo "Set ANDROID_NDK to .../ndk/<version>/toolchains/llvm/prebuilt/<host>" >&2
    exit 1
fi

"$CC" \
    --target=aarch64-linux-android29 \
    --sysroot="$SYS" \
    -resource-dir "$CLANG_DIR" \
    --rtlib=compiler-rt \
    -I"$HERE" \
    -Os -static -s -pthread \
    -fno-strict-aliasing \
    -fno-unwind-tables -fno-asynchronous-unwind-tables \
    -Wl,--gc-sections -ffunction-sections \
    "$HERE/timer.c" \
    -o "$OUT"

echo "built: $OUT"
