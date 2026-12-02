#!/bin/bash
# Build the 4 KB system: a root filesystem small enough for one TXT record on
# an ordinary hosted DNS zone, where a record is limited to about 4 KB and
# must be text. Output: build/tiny.txt, the base64 of a compressed cpio
# archive whose only program is tiny/sh.c.
set -euo pipefail
. "$(dirname "$0")/env.sh"
LIMIT="${LIMIT:-2300}"   # characters of TXT content the DNS host accepts (Cloudflare: 2,300 works, 2,600 fails)
T="$BUILD/tiny-root"
rm -rf "$T"
mkdir -p "$T"/{dev,proc,sys,tmp}
gcc -Os -static -nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables \
    -fno-unwind-tables -fno-pic -no-pie -fno-ident -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,norelro -Wl,-z,max-page-size=4096 \
    -o "$T/init" "$ROOT/tiny/sh.c"
strip -s -R .comment -R .note.gnu.property "$T/init"
(cd "$T" && find . | sort | fakeroot cpio -o -H newc --quiet) > "$BUILD/tiny.cpio"
# For inputs this small either compressor can win; keep the smaller.
xz -9e --check=crc32 -c "$BUILD/tiny.cpio" > "$BUILD/tiny.xz"
gzip -9 -n -c "$BUILD/tiny.cpio" > "$BUILD/tiny.gz"
best="$BUILD/tiny.xz"
[ "$(stat -c %s "$BUILD/tiny.gz")" -lt "$(stat -c %s "$best")" ] && best="$BUILD/tiny.gz"
base64 -w0 "$best" > "$BUILD/tiny.txt"
echo "init: $(stat -c %s "$T/init") bytes; cpio: $(stat -c %s "$BUILD/tiny.cpio"); xz: $(stat -c %s "$BUILD/tiny.xz"); gz: $(stat -c %s "$BUILD/tiny.gz")"
echo "tiny.txt: $(stat -c %s "$BUILD/tiny.txt") characters of TXT content (limit $LIMIT)"
[ "$(stat -c %s "$BUILD/tiny.txt")" -le "$LIMIT" ] || { echo "too big"; exit 1; }
rm -f "$BUILD/tiny.cpio" "$BUILD/tiny.xz" "$BUILD/tiny.gz"
