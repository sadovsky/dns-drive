#!/bin/bash
# Run a stock BIND 9 as the authoritative server for the demo zone, accepting
# RFC 2136 updates signed with the demo TSIG key. Runs in the foreground.
#   scripts/bind.sh          keep existing zone data
#   scripts/bind.sh --fresh  start from an empty zone
set -euo pipefail
. "$(dirname "$0")/env.sh"
NAMED="${NAMED:-$(command -v named || echo "$TOOLS/bind/usr/sbin/named")}"
DIR="$BUILD/bind"
[ "${1:-}" = "--fresh" ] && rm -rf "$DIR"
mkdir -p "$DIR"
cat > "$DIR/named.conf" <<CONF
options {
    directory "$DIR";
    pid-file "$DIR/named.pid";
    listen-on port $DNS_PORT { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    max-journal-size 16m;
};
key "$KEY_NAME" { algorithm hmac-sha256; secret "$KEY_SECRET"; };
zone "$ZONE" {
    type primary;
    file "zone.db";
    allow-update { key "$KEY_NAME"; };
};
CONF
[ -f "$DIR/zone.db" ] || cat > "$DIR/zone.db" <<ZONEFILE
\$TTL 60
@ IN SOA ns.$ZONE. hostmaster.$ZONE. 1 3600 600 86400 60
@ IN NS ns.$ZONE.
ns IN A 127.0.0.1
ZONEFILE
exec "$NAMED" -g -c "$DIR/named.conf"
