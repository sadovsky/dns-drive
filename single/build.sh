#!/bin/sh
# Runs inside the Alpine build root: compile the userland of the
# single-record system (sash plus a tiny init), statically against musl.
set -eu
FLAGS="-Os -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables"
cd /root
[ -d sash-3.8 ] || {
    wget -q http://deb.debian.org/debian/pool/main/s/sash/sash_3.8.orig.tar.gz
    tar xzf sash_3.8.orig.tar.gz
}
cd sash-3.8
make clean >/dev/null
make HAVE_GZIP=0 HAVE_LINUX_ATTR=0 LIBS= LDFLAGS="-static -Wl,--gc-sections" \
    OPT="$FLAGS -std=gnu89 -D_GNU_SOURCE -w" >/dev/null
gcc $FLAGS -static -Wl,--gc-sections -o /tmp/init /src/single/init.c
strip -s -R .comment sash /tmp/init
mkdir -p /src/build/single-bin
cp sash /tmp/init /src/build/single-bin/
