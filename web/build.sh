#!/bin/sh
# Assemble the static browser demo into ./dist (relative to where this is
# run from). Works from the repository root or from inside web/.
set -eu
OUT="$PWD/dist"
cd "$(dirname "$0")"
[ -f config.js ] || cp config.example.js config.js
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R index.html dnsboot.js style.css config.js vendor "$OUT/"
echo "browser demo written to $OUT"
