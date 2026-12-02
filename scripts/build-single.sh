#!/bin/bash
# (No BCJ filter: the busybox unxz in the initramfs cannot decode it.)
# Build the single-record system: a complete (tiny) root filesystem as an
# xz-compressed cpio archive small enough for one TXT record, i.e. at most
# 65,535 bytes of rdata. Output: build/single.cpio.xz
set -euo pipefail
. "$(dirname "$0")/env.sh"
"$ROOT/scripts/alpine-build.sh" /src/single/build.sh
S="$BUILD/single-root"
rm -rf "$S"
mkdir -p "$S"/{bin,dev,proc,sys,tmp,root,etc}
cp -r "$ROOT/single/root/." "$S/"
cp "$BUILD/single-bin/init" "$S/init"
cp "$BUILD/single-bin/sash" "$S/bin/sash"
(cd "$S" && find . | sort | fakeroot cpio -o -H newc --quiet) |
    xz -9e --check=crc32 > "$BUILD/single.cpio.xz"
SIZE=$(stat -c %s "$BUILD/single.cpio.xz")
RDATA=$((SIZE + (SIZE + 254) / 255))
echo "single.cpio.xz: $SIZE bytes, $RDATA bytes as TXT rdata (limit 65535, $((65535 - RDATA)) to spare)"
[ "$RDATA" -le 65300 ] || { echo "too big for one record"; exit 1; }
