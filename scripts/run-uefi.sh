#!/bin/bash
# Boot with nothing of Linux stored locally: UEFI firmware starts dnsboot.efi
# (loader/), which fetches the kernel and the initramfs from DNS TXT records
# and starts them. After that the boot continues as in run-qemu.sh, so SERVER,
# RECORD, DISK and KEY_FILE mean the same.
#   BOOT_SERVER   DoH endpoint (plain http://) holding the kernel and initramfs
#   KERNEL_NAME, INITRD_NAME   record names (default kernel.$ZONE, initrd.$ZONE)
set -euo pipefail
. "$(dirname "$0")/env.sh"
BOOT_SERVER="${BOOT_SERVER:-http://10.0.2.2:8787/dns-query}"
SERVER="${SERVER:-$BOOT_SERVER}"
DISK="${DISK:-root}"
KERNEL_NAME="${KERNEL_NAME:-kernel.$ZONE}"
INITRD_NAME="${INITRD_NAME:-initrd.$ZONE}"
# The firmware's own hostname lookup times out under QEMU's user network, so
# resolve the endpoint here and hand the loader the address.
BOOT_HOST="$(echo "$BOOT_SERVER" | cut -d/ -f3 | cut -d: -f1)"
BOOT_ADDR=""
case "$BOOT_HOST" in
    *[a-zA-Z]*) BOOT_ADDR="dnsboot.addr=$(getent ahostsv4 "$BOOT_HOST" | awk 'NR==1 { print $1 }')" ;;
esac
LOADER="$ROOT/loader/target/x86_64-unknown-uefi/release/dnsboot.efi"
if command -v qemu-system-x86_64 >/dev/null; then
    QEMU=(qemu-system-x86_64)
else
    Q="$TOOLS/qemu"
    export LD_LIBRARY_PATH="$Q/usr/lib/x86_64-linux-gnu:$Q/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export QEMU_MODULE_DIR="$Q/usr/lib/x86_64-linux-gnu/qemu"
    QEMU=("$Q/usr/bin/qemu-system-x86_64" -L "$Q/usr/share/qemu" -L "$Q/usr/share/seabios" -L "$Q/usr/lib/ipxe/qemu")
fi
OVMF="/usr/share/OVMF"
[ -f "$OVMF/OVMF_CODE.fd" ] || OVMF="$TOOLS/ovmf/usr/share/OVMF"
cp "$OVMF/OVMF_VARS.fd" "$BUILD/ovmf-vars.fd"
BOOT="dnsdrive.zone=$ZONE dnsdrive.disk=$DISK dnsdrive.key=$DNSDRIVE_KEY"
[ -n "${RECORD:-}" ] && BOOT="dnsdrive.record=$RECORD"
ACCEL=(-accel tcg,thread=multi)
[ -w /dev/kvm ] && ACCEL=(-accel kvm -cpu host)
exec "${QEMU[@]}" "${ACCEL[@]}" -smp 2 -m 768 -nodefaults -display none -serial mon:stdio -no-reboot \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF/OVMF_CODE.fd" \
    -drive if=pflash,format=raw,file="$BUILD/ovmf-vars.fd" \
    -kernel "$LOADER" \
    -append "dnsboot.server=$BOOT_SERVER $BOOT_ADDR dnsboot.kernel=$KERNEL_NAME dnsboot.initrd=$INITRD_NAME console=ttyS0 loglevel=4 dnsdrive.server=$SERVER $BOOT" \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci "$@"
