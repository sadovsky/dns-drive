#!/bin/bash
# Download the third-party pieces into tools/ (no root needed):
#   - the Alpine "virt" kernel and its modules, a static busybox, the minirootfs
#   - an Alpine build root with gcc, for compiling the single-record userland
# QEMU, UEFI firmware and BIND are not fetched here: install them (apt install
# qemu-system-x86 ovmf bind9) or unpack the .debs under tools/qemu, tools/ovmf
# and tools/bind.
set -euo pipefail
. "$(dirname "$0")/env.sh"
MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine/v3.22}"
A="$TOOLS/alpine"
mkdir -p "$A/kernel" "$A/bb" "$TOOLS/abuild/root"
cd "$A"
version() { # newest version of a package in the main repository
    curl -fsSL "$MIRROR/main/x86_64/APKINDEX.tar.gz" | tar -xzO APKINDEX | awk -v RS= -v p="$1" '$0 ~ "(^|\n)P:" p "\n"' | sed -n 's/^V://p'
}
if [ ! -f kernel/boot/vmlinuz-virt ]; then
    curl -fsSL "$MIRROR/main/x86_64/linux-virt-$(version linux-virt).apk" | tar -xz -C kernel 2>/dev/null
fi
if [ ! -f bb/bin/busybox.static ]; then
    curl -fsSL "$MIRROR/main/x86_64/busybox-static-$(version busybox-static).apk" | tar -xz -C bb 2>/dev/null
fi
if ! ls alpine-minirootfs-*.tar.gz >/dev/null 2>&1; then
    file="$(curl -fsSL "$MIRROR/releases/x86_64/latest-releases.yaml" | sed -n 's/^ *file: \(alpine-minirootfs-.*\)$/\1/p' | head -1)"
    curl -fsSLO "$MIRROR/releases/x86_64/$file"
fi
if [ ! -x "$TOOLS/abuild/root/usr/bin/gcc" ]; then
    tar -xzf alpine-minirootfs-*.tar.gz -C "$TOOLS/abuild/root" 2>/dev/null || true
    cp /etc/resolv.conf "$TOOLS/abuild/root/etc/resolv.conf"
    "$ROOT/scripts/alpine-build.sh" apk add --no-cache build-base linux-headers
fi

# 32-bit pieces: the kernel for the in-browser emulator (v86 is 32-bit only)
# and a build root for a 32-bit busybox, which runs on both kernels.
A32="$TOOLS/alpine32"
mkdir -p "$A32/kernel" "$TOOLS/abuild-x86/root"
version32() {
    curl -fsSL "$MIRROR/main/x86/APKINDEX.tar.gz" | tar -xzO APKINDEX | awk -v RS= -v p="$1" '$0 ~ "(^|\n)P:" p "\n"' | sed -n 's/^V://p'
}
if [ ! -f "$A32/kernel/boot/vmlinuz-virt" ]; then
    curl -fsSL "$MIRROR/main/x86/linux-virt-$(version32 linux-virt).apk" | tar -xz -C "$A32/kernel" 2>/dev/null
fi
if [ ! -x "$TOOLS/abuild-x86/root/usr/bin/gcc" ]; then
    file="$(curl -fsSL "$MIRROR/releases/x86/latest-releases.yaml" | sed -n 's/^ *file: \(alpine-minirootfs-.*\)$/\1/p' | head -1)"
    curl -fsSL "$MIRROR/releases/x86/$file" | tar -xz -C "$TOOLS/abuild-x86/root" 2>/dev/null || true
    cp /etc/resolv.conf "$TOOLS/abuild-x86/root/etc/resolv.conf"
    ALPINE_ARCH=x86 "$ROOT/scripts/alpine-build.sh" apk add --no-cache build-base linux-headers
fi
echo "tools ready in $TOOLS"
