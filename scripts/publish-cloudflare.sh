#!/bin/bash
# Publish a text payload (build/tiny.txt, build/multi.txt) as TXT records in a
# Cloudflare-hosted zone, using the cf CLI.
#   scripts/publish-cloudflare.sh ZONE NAME FILE
# A payload that fits one record goes to NAME. A larger one is split into
# p0.NAME, p1.NAME, ... with the index ("dnsdrive-parts=N") at NAME.
# Records are created, never overwritten: delete old ones first.
set -euo pipefail
. "$(dirname "$0")/env.sh"
ZONE_NAME="$1" NAME="$2" FILE="$3"
PART="${PART:-2200}"   # Cloudflare accepts 2,300 characters of TXT content and refuses 2,600
python3 - "$NAME" "$FILE" "$PART" > "$BUILD/publish.json" <<'PY'
import json, sys
name, path, part = sys.argv[1], sys.argv[2], int(sys.argv[3])
data = open(path).read().strip()
def txt(owner, content):  # TXT content as quoted strings of at most 255 characters
    quoted = " ".join('"%s"' % content[i:i + 255] for i in range(0, len(content), 255))
    return {"type": "TXT", "name": owner, "content": quoted, "ttl": 300, "comment": "dns-drive demo"}
if len(data) <= part:
    posts = [txt(name, data)]
else:
    parts = [data[i:i + part] for i in range(0, len(data), part)]
    posts = [txt(f"p{i}.{name}", p) for i, p in enumerate(parts)] + [txt(name, f"dnsdrive-parts={len(parts)}")]
print(json.dumps(posts))
PY
# Send in small batches; one large request is rejected by the API.
python3 - "$BUILD/publish.json" <<'PY'
import json, sys
posts = json.load(open(sys.argv[1]))
for n, i in enumerate(range(0, len(posts), 10)):
    json.dump(posts[i:i + 10], open(f"{sys.argv[1]}.{n}", "w"))
PY
created=0
for batch in "$BUILD"/publish.json.*; do
    cf dns records batch -z "$ZONE_NAME" --posts "@$batch" > "$BUILD/publish.out" 2>&1 ||
        { tail -20 "$BUILD/publish.out"; echo "stopped after $created records"; exit 1; }
    created=$((created + $(grep -c '"id"' "$BUILD/publish.out")))
    rm -f "$batch"
done
echo "created $created records under $NAME"
rm -f "$BUILD/publish.json" "$BUILD"/publish.json.* "$BUILD/publish.out"
