#!/bin/bash
# Build the multi-record system: a busybox root filesystem as base64 text,
# to be split across many TXT records. Output: build/multi.txt
set -euo pipefail
. "$(dirname "$0")/env.sh"
PART="${PART:-2200}"     # characters of TXT content per record (Cloudflare refuses ~2,600)
# Built 32-bit: it runs on the 64-bit kernel too, and the in-browser emulator
# can only run 32-bit code.
ALPINE_ARCH=x86 "$ROOT/scripts/alpine-build.sh" /src/multi/build.sh
M="$BUILD/multi-root"
rm -rf "$M"
mkdir -p "$M"/{bin,dev,proc,sys,tmp,root,etc}
cp -r "$ROOT/multi/root/." "$M/"
chmod +x "$M/init"
cp "$BUILD/multi-bin/busybox" "$M/bin/busybox"
(cd "$M" && find . | sort | fakeroot cpio -o -H newc --quiet) | xz -9e --check=crc32 | base64 -w0 > "$BUILD/multi.txt"
SIZE=$(stat -c %s "$BUILD/multi.txt")
echo "busybox: $(stat -c %s "$M/bin/busybox") bytes; multi.txt: $SIZE characters = $(((SIZE + PART - 1) / PART)) records of $PART, plus one index record"
