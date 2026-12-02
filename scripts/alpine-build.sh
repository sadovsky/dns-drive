#!/bin/bash
# Run a command inside the Alpine build root (rootless, via bubblewrap), with
# the repository mounted at /src. Used to compile static musl binaries.
# ALPINE_ARCH=x86 selects the 32-bit build root (tools/abuild-x86).
set -euo pipefail
. "$(dirname "$0")/env.sh"
ABUILD="$TOOLS/abuild"
[ "${ALPINE_ARCH:-x86_64}" = x86_64 ] || ABUILD="$TOOLS/abuild-$ALPINE_ARCH"
exec bwrap --bind "$ABUILD/root" / --dev /dev --proc /proc --tmpfs /tmp --bind "$ROOT" /src \
    --unshare-user --uid 0 --gid 0 --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin --setenv HOME /root --chdir / "$@"
