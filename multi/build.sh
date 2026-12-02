#!/bin/sh
# Runs inside the Alpine build root: build a static busybox with the options
# listed in multi/busybox-options.
set -eu
cd /root
[ -d busybox-1.37.0 ] || {
    wget -q https://busybox.net/downloads/busybox-1.37.0.tar.bz2
    tar xjf busybox-1.37.0.tar.bz2
}
cd busybox-1.37.0
make allnoconfig >/dev/null 2>&1
for opt in $(grep -v '^#' /src/multi/busybox-options); do
    sed -i "s/^# CONFIG_$opt is not set/CONFIG_$opt=y/" .config
    grep -q "^CONFIG_$opt=y" .config || { echo "unknown busybox option $opt"; exit 1; }
done
yes "" | make oldconfig >/dev/null 2>&1
# Options silently dropped by oldconfig have an unmet dependency.
for opt in $(grep -v "^#" /src/multi/busybox-options); do
    grep -q "^CONFIG_$opt=y" .config || { echo "busybox option $opt did not take effect"; exit 1; }
done
make -j"$(nproc)" >/dev/null 2>&1 || { make 2>&1 | tail -20; exit 1; }
strip -s -R .comment busybox
mkdir -p /src/build/multi-bin
cp busybox /src/build/multi-bin/busybox
