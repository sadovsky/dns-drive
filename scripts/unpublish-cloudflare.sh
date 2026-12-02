#!/bin/bash
# Remove a payload published by publish-cloudflare.sh: the TXT record at NAME
# and its parts p0.NAME, p1.NAME, ...
#   scripts/unpublish-cloudflare.sh ZONE NAME
set -euo pipefail
. "$(dirname "$0")/env.sh"
ZONE_NAME="$1" NAME="$2"
cf dns records list -z "$ZONE_NAME" --type TXT --per-page 1000 > "$BUILD/records.json"
python3 - "$BUILD/records.json" "$NAME" <<'PY'
import json, re, sys
records = json.load(open(sys.argv[1]))
records = records.get("result", records) if isinstance(records, dict) else records
name = sys.argv[2]
mine = [{"id": r["id"]} for r in records
        if r["type"] == "TXT" and (r["name"] == name or re.fullmatch(r"p\d+\." + re.escape(name), r["name"]))]
for n, i in enumerate(range(0, len(mine), 50)):
    json.dump(mine[i:i + 50], open(f"{sys.argv[1]}.{n}", "w"))
print(f"deleting {len(mine)} records")
PY
for batch in "$BUILD"/records.json.*; do
    [ -e "$batch" ] || break
    cf dns records batch -z "$ZONE_NAME" --deletes "@$batch" > /dev/null
    rm -f "$batch"
done
rm -f "$BUILD/records.json"
