#!/usr/bin/env sh
# Public-repo release gate: run before every commit and before any push.
# Scans every reachable commit (blobs and messages), the index and the
# worktree, after canonicalising encodings. See scripts/hygiene_check.py.
#   scripts/hygiene-check.sh              full gate (worktree + history)
#   scripts/hygiene-check.sh --self-test  plant generated samples in every encoding
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec python3 -I "$root/scripts/hygiene_check.py" --repo "$root" "$@"
