# Shared settings for the local demo. Source this file.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="${TOOLS:-$ROOT/tools}"
BUILD="$ROOT/build"
ZONE="${ZONE:-dnsdrive.test}"
DNS_PORT="${DNS_PORT:-5353}"
KEY_NAME="${KEY_NAME:-dnsdrive-key}"
DNSDRIVE="$ROOT/client/target/x86_64-unknown-linux-musl/release/dnsdrive"
mkdir -p "$BUILD"
# One TSIG secret for the local demo, generated on first use.
# Set KEY_FILE to use another secret (e.g. the deployed Worker's).
KEY_FILE="${KEY_FILE:-$BUILD/tsig.secret}"
[ -f "$KEY_FILE" ] || head -c 32 /dev/urandom | base64 > "$KEY_FILE"
KEY_SECRET="$(cat "$KEY_FILE")"
export DNSDRIVE_KEY="$KEY_NAME:$KEY_SECRET"
