#!/bin/bash
# Build the two artifacts of the distro:
#   build/initramfs.gz  the only thing that boots from local media: busybox,
#                       a handful of kernel modules and the dnsdrive client
#   build/root.img      the ext4 root filesystem that gets pushed into DNS
# Needs no root: Alpine packages are unpacked by hand and the image is made
# with fakeroot + mke2fs -d.
set -euo pipefail
. "$(dirname "$0")/env.sh"
ALPINE="$TOOLS/alpine"
KERNEL_VERSION="$(ls "$ALPINE/kernel/lib/modules")"
ROOT_SIZE="${ROOT_SIZE:-64M}"

[ -x "$DNSDRIVE" ] || { echo "build the client first (see README)"; exit 1; }

# ---- initramfs ------------------------------------------------------------
I="$BUILD/initramfs"
rm -rf "$I"
mkdir -p "$I"/{bin,dev,proc,sys,etc,newroot,tmp,lib/modules/"$KERNEL_VERSION"}
cp "$ALPINE/bb/bin/busybox.static" "$I/bin/busybox"
cp "$DNSDRIVE" "$I/bin/dnsdrive"
cp "$ROOT/boot/init" "$I/init"
cp "$ROOT/boot/udhcpc.sh" "$I/etc/udhcpc.sh"
chmod +x "$I/init" "$I/etc/udhcpc.sh"
# Only the modules the boot path needs, plus whatever they depend on.
for module in virtio_net af_packet nbd ext4; do
    /sbin/modprobe -d "$ALPINE/kernel" -S "$KERNEL_VERSION" --show-depends "$module" |
        awk '$1 == "insmod" { print $2 }'
done | sort -u | while read -r ko; do
    rel="${ko#"$ALPINE/kernel"/}"
    mkdir -p "$I/$(dirname "$rel")"
    cp "$ko" "$I/$rel"
done
# Ship them uncompressed (the initramfs is gzipped anyway) so the kernel can
# load them directly, and make modules.dep match.
find "$I/lib/modules" -name '*.ko.gz' -exec gunzip {} +
sed 's/\.ko\.gz/.ko/g' "$ALPINE/kernel/lib/modules/$KERNEL_VERSION/modules.dep" > "$I/lib/modules/$KERNEL_VERSION/modules.dep"
(cd "$I" && find . | fakeroot cpio -o -H newc --quiet | gzip -9) > "$BUILD/initramfs.gz"
cp "$ALPINE/kernel/boot/vmlinuz-virt" "$BUILD/vmlinuz"

# ---- root filesystem ------------------------------------------------------
R="$BUILD/rootfs"
rm -rf "$R" "$BUILD/root.img"
mkdir -p "$R"
fakeroot sh -euc "
    tar -xzf '$ALPINE'/alpine-minirootfs-*.tar.gz -C '$R'
    cp -r '$ROOT'/rootfs-overlay/. '$R'/
    chown -R 0:0 '$R'/etc/inittab '$R'/etc/motd '$R'/etc/hostname '$R'/etc/profile.d/dnsdrive.sh
    # No journal: every journal block would be one more DNS UPDATE.
    mke2fs -q -t ext4 -O ^has_journal -m 0 -E lazy_itable_init=0 -L dnsdrive -d '$R' '$BUILD/root.img' '$ROOT_SIZE'
"
ls -l "$BUILD/vmlinuz" "$BUILD/initramfs.gz" "$BUILD/root.img"
