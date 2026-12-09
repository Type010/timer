#!/usr/bin/env bash
# Cross-compile stellar-extract for Android.
# Usage: build-android.sh [aarch64-linux-android|x86_64-linux-android]
# The NDK sysroot is host-independent, so WSL clang can use the Windows NDK.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SYS="${ANDROID_NDK_SYSROOT:-/mnt/c/Users/Administrator/AppData/Local/Android/Sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/sysroot}"
NDK_PREBUILT="$(dirname "$SYS")"
TARGET="${1:-aarch64-linux-android}"
ARCH="${TARGET%%-*}"
CLANG_RT="$NDK_PREBUILT/lib/clang/19/lib/linux/$ARCH"
API=31
TARGET_ENV="$(printf '%s' "$TARGET" | tr '[:lower:]-' '[:upper:]_')"

if [ ! -d "$SYS" ]; then
    echo "NDK sysroot not found: $SYS" >&2
    echo "Set ANDROID_NDK_SYSROOT to .../ndk/<version>/toolchains/llvm/prebuilt/<host>/sysroot" >&2
    exit 1
fi
if [ ! -d "$CLANG_RT" ]; then
    echo "clang runtime dir not found: $CLANG_RT" >&2
    exit 1
fi

cd "$HERE"
env \
  "CC_${TARGET}=clang" \
  "CFLAGS_${TARGET}=--target=${TARGET}${API} --sysroot=${SYS}" \
  "CARGO_TARGET_${TARGET_ENV}_LINKER=clang" \
  "CARGO_TARGET_${TARGET_ENV}_RUSTFLAGS=-C link-arg=--target=${TARGET}${API} -C link-arg=--sysroot=${SYS} -C link-arg=-L${CLANG_RT}" \
  cargo build --release --target "$TARGET"
echo "built: $HERE/target/${TARGET}/release/stellar-extract"
