#!/usr/bin/env bash
# ./kit reset must never touch overlay resources. Copies the kit to a
# temporary directory under a throwaway Compose project, adds a test
# compose.local.yaml that declares an extra volume, populates that volume and
# one kit volume, runs ./kit reset --yes and checks that the overlay volume
# survives with its data while the kit volume is gone. Needs Docker; starts no
# LyftData container. Cleans up after itself.
set -euo pipefail
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
probe_image=$(sed -n 's/^ *image: \(curlimages\/curl:[^ ]*\)$/\1/p' "$repo/compose.yaml")
[ -n "$probe_image" ] || { echo "no probe image in compose.yaml" >&2; exit 1; }
project="kit-reset-test-$$"
work=$(mktemp -d "${TMPDIR:-/tmp}/kit-reset-test.XXXXXX")
cleanup() {
  docker volume rm -f "${project}_overlay-keep" "${project}_run-receipts" >/dev/null 2>&1 || true
  docker network rm "${project}_default" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
vol_exists() { docker volume inspect "$1" >/dev/null 2>&1; }

(cd "$repo" && git ls-files -z --cached --others --exclude-standard | xargs -0 tar -cf - --ignore-failed-read 2>/dev/null) \
  | tar -xf - -C "$work"
mkdir -p "$work/secrets"
: > "$work/secrets/lyftdata.env"
: > "$work/secrets/object-store.env"
# Non-empty only to satisfy compose interpolation; no LyftData container starts.
printf 'LYFTDATA_LICENSE_EULA_ACCEPT=reset-scope-test\n' > "$work/.env"
cat > "$work/compose.local.yaml" <<YAML
services:
  overlay-probe:
    image: $probe_image
    user: "0"
    entrypoint: ["sh", "-c"]
    command: ["echo overlay > /keep/marker && echo kit > /kitvol/marker"]
    volumes:
      - overlay-keep:/keep
      - run-receipts:/kitvol
volumes:
  overlay-keep: {}
YAML

docker compose --project-directory "$work" -p "$project" -f "$work/compose.yaml" -f "$work/compose.local.yaml" \
  run --rm -T overlay-probe >/dev/null 2>&1
vol_exists "${project}_overlay-keep" || fail "setup: overlay volume was not created"
vol_exists "${project}_run-receipts" || fail "setup: kit volume was not created"

if COMPOSE_PROJECT_NAME="$project" "$work/kit" reset >/dev/null 2>&1; then fail "reset without --yes did not refuse"; fi
vol_exists "${project}_run-receipts" || fail "reset without --yes removed a volume"

COMPOSE_PROJECT_NAME="$project" "$work/kit" reset --yes
vol_exists "${project}_run-receipts" && fail "kit volume ${project}_run-receipts survived reset"
vol_exists "${project}_overlay-keep" || fail "overlay volume ${project}_overlay-keep was removed by reset"
marker=$(docker run --rm -v "${project}_overlay-keep:/keep:ro" --entrypoint cat "$probe_image" /keep/marker)
[ "$marker" = overlay ] || fail "overlay volume data changed: '$marker'"
echo "PASS: reset removed the kit volume and kept the overlay volume ${project}_overlay-keep with its data"
