#!/bin/bash
# Boot the distro in QEMU. The VM has no disk: only a kernel and the
# initramfs. Extra arguments are passed to QEMU.
#   SERVER=tcp://10.0.2.2:5353 scripts/run-qemu.sh       (local BIND, the default)
#   SERVER=https://example.workers.dev/dns-query scripts/run-qemu.sh
#   RECORD=os.dnsdrive.test scripts/run-qemu.sh         (single-record system)
set -euo pipefail
. "$(dirname "$0")/env.sh"
SERVER="${SERVER:-tcp://10.0.2.2:$DNS_PORT}"   # 10.0.2.2 is the host, seen from the guest
DISK="${DISK:-root}"
if command -v qemu-system-x86_64 >/dev/null; then
    QEMU=(qemu-system-x86_64)
else
    Q="$TOOLS/qemu"
    export LD_LIBRARY_PATH="$Q/usr/lib/x86_64-linux-gnu:$Q/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export QEMU_MODULE_DIR="$Q/usr/lib/x86_64-linux-gnu/qemu"
    QEMU=("$Q/usr/bin/qemu-system-x86_64" -L "$Q/usr/share/qemu" -L "$Q/usr/share/seabios" -L "$Q/usr/lib/ipxe/qemu")
fi
BOOT="dnsdrive.zone=$ZONE dnsdrive.disk=$DISK dnsdrive.key=$DNSDRIVE_KEY"
[ -n "${RECORD:-}" ] && BOOT="dnsdrive.record=$RECORD"
ACCEL=(-accel tcg,thread=multi)
[ -w /dev/kvm ] && ACCEL=(-accel kvm -cpu host)
exec "${QEMU[@]}" "${ACCEL[@]}" -smp 2 -m 512 -nodefaults -display none -serial mon:stdio -no-reboot \
    -kernel "$BUILD/vmlinuz" -initrd "$BUILD/initramfs.gz" \
    -append "console=ttyS0 loglevel=4 dnsdrive.server=$SERVER $BOOT" \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci "$@"
