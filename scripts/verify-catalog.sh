#!/usr/bin/env sh
# Verify the Catalog bundle against its SHA-256 pin and its provenance record.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
bundle="$root/catalog/demo-bundle.json"
expected=$(awk '{print $1}' "$root/catalog/demo-bundle.json.sha256")
actual=$(sha256sum "$bundle" | awk '{print $1}')
[ "$expected" = "$actual" ] || { echo "catalog bundle SHA-256 mismatch: $actual != $expected" >&2; exit 1; }
python3 - "$bundle" "$root/catalog/PROVENANCE.json" "$actual" <<'PY'
import json, sys
bundle, prov, sha = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
items = sorted(f"{kind}:{i['name']}@{i['version']}" for kind, xs in bundle["items"].items() for i in xs)
errors = []
if bundle["bundle_id"] != prov["bundle_id"]: errors.append("bundle_id differs from PROVENANCE.json")
if sha != prov["file_sha256"]: errors.append("file SHA-256 differs from PROVENANCE.json")
if items != sorted(prov["items"]): errors.append(f"items differ from PROVENANCE.json: {items}")
if errors:
    sys.exit("\n".join(errors))
PY
echo "catalog bundle verified: $actual"
