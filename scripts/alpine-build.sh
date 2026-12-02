#!/bin/bash
# Run a command inside the Alpine build root (rootless, via bubblewrap), with
# the repository mounted at /src. Used to compile static musl binaries.
set -euo pipefail
. "$(dirname "$0")/env.sh"
exec bwrap --bind "$TOOLS/abuild/root" / --dev /dev --proc /proc --tmpfs /tmp --bind "$ROOT" /src \
    --unshare-user --uid 0 --gid 0 --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin --setenv HOME /root --chdir / "$@"
