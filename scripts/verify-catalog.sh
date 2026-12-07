#!/usr/bin/env sh
# Verify each Catalog bundle against its SHA-256 pin and its provenance record.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
verify() {
  bundle="$root/catalog/$1.json"
  prov="$root/catalog/$2"
  expected=$(awk '{print $1}' "$bundle.sha256")
  actual=$(sha256sum "$bundle" | awk '{print $1}')
  [ "$expected" = "$actual" ] || { echo "catalog bundle $1 SHA-256 mismatch: $actual != $expected" >&2; exit 1; }
  python3 - "$bundle" "$prov" "$actual" <<'PY'
import json, sys
bundle, prov, sha = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
items = sorted(f"{kind}:{i['name']}@{i['version']}" for kind, xs in bundle["items"].items() for i in xs)
errors = []
if bundle["bundle_id"] != prov["bundle_id"]: errors.append("bundle_id differs from " + sys.argv[2])
if sha != prov["file_sha256"]: errors.append("file SHA-256 differs from " + sys.argv[2])
if items != sorted(prov["items"]): errors.append(f"items differ from {sys.argv[2]}: {items}")
if errors:
    sys.exit("\n".join(errors))
PY
  echo "catalog bundle verified: $1 $actual"
}
verify demo-bundle PROVENANCE.json
verify security-bundle security-PROVENANCE.json
