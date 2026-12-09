#!/usr/bin/env bash
# Build zclean.ko against a prepared 5.15 kernel tree.
#
# Usage:
#   KSRC=/path/to/kernel ./build.sh
#   KSRC=/path/to/kernel CC=clang LD=ld.lld ./build.sh
#
# The target device is 5.15.197-gfdd366a15376-dirty.  The module is loaded
# through `ksud insmod`, which resolves undefined symbols and tolerates
# vermagic differences, so an exact vendor release string is not required.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
KSRC="${KSRC:-}"
if [ -z "$KSRC" ] || [ ! -d "$KSRC" ]; then
    echo "ERR: set KSRC to a prepared 5.15 kernel tree" >&2
    exit 1
fi

CC="${CC:-clang}"
LD="${LD:-ld.lld}"
MAKE="${MAKE:-make}"

"$MAKE" -C "$KSRC" M="$SRC" ARCH=arm64 LLVM=1 CC="$CC" LD="$LD" \
    KBUILD_MODPOST_WARN=1 modules

echo "built: $SRC/zclean.ko"
