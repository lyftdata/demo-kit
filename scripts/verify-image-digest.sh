#!/usr/bin/env sh
# Verify the pinned Product image against the release manifest and the registry.
#  1. compose.yaml pins ghcr.io/lyftdata/dist:<tag>@<digest>.
#  2. RELEASE.json (downloads.lyftdata.com) names the same tag, run_docker=true,
#     and container.digest equal to the pinned digest.
#  3. The registry resolves <tag> to the same index digest.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
release_url=${KIT_RELEASE_URL:-https://downloads.lyftdata.com/release/v3.0.1/RELEASE.json}
ref=$(sed -n 's/^x-lyftdata-image: &lyftdata-image //p' "$root/compose.yaml")
repo_tag=${ref%@*}
pinned=${ref##*@}
tag=${repo_tag##*:}
case "$pinned" in sha256:????????????????????????????????????????????????????????????????) ;; *)
  echo "compose.yaml does not pin the Product image by digest" >&2; exit 1 ;;
esac
grep -q "KIT_IMAGE_DIGEST: $pinned\$" "$root/compose.yaml" \
  || { echo "compose.yaml KIT_IMAGE_DIGEST differs from the pinned image digest" >&2; exit 1; }

release=$(curl -fsS --max-time 20 "$release_url")
printf '%s' "$release" | python3 -c '
import json, sys
tag, pinned = sys.argv[1], sys.argv[2]
r = json.load(sys.stdin)
c = r.get("container") or {}
errors = []
if r.get("tag") != tag: errors.append("release tag %s != pinned tag %s" % (r.get("tag"), tag))
if r.get("run_docker") is not True: errors.append("release run_docker is not true")
if c.get("digest") != pinned: errors.append("release container.digest %s != pinned %s" % (c.get("digest"), pinned))
if errors:
    sys.exit("\n".join(errors))
' "$tag" "$pinned"

registry=$(docker buildx imagetools inspect "$repo_tag" | awk '/^Digest:/ {print $2; exit}')
[ "$registry" = "$pinned" ] || { echo "registry digest $registry != pinned $pinned" >&2; exit 1; }
echo "image verified: $repo_tag@$pinned (RELEASE.json container.digest and registry agree)"
