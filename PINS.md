# Image and artefact pins

Every external image the kit pulls is pinned by an immutable digest, verified
with `docker buildx imagetools inspect` and a pull by digest: on 1 Dec 2026
(SAST), and for the LyftData image again on 3 Dec 2026 (SAST) after the re-pin
to the v3.0.1 GA release and on 7 Dec 2026 (SAST) after the re-pin to v3.0.2 GA. The two kit-built images
(`lyftdata-demo-kit/kit-tools:local` and `lyftdata-demo-kit/mock-http:local`) are built
locally by `./kit up` from this repository. They carry mutable `:local` tags, and their
reproducibility comes from the digest-pinned base images and hash-pinned Python requirements
listed below.

| Use | Reference | Digest | Verification |
|---|---|---|---|
| LyftData Server (and CLI helpers) | `ghcr.io/lyftdata/dist:v3.0.2` | `sha256:074217a9d8eb17046eeb3a3dbae42786479df06ffc5008e8d92485a3a814bbbc` (index; linux/amd64 `sha256:81267742…`, linux/arm64 `sha256:17442e88…`; `:latest` still pointed at v3.0.1 on 7 Dec 2026) | `scripts/verify-image-digest.sh`: equals `container.digest` in `https://downloads.lyftdata.com/release/v3.0.2/RELEASE.json` (tag `v3.0.2`, channel `release`, `run_docker: true`, `source_commit` `9eb5c3a5…`) and the registry's index digest for the tag; anonymous pull |
| Readiness probe (`kit-wait`) | `curlimages/curl:8.23.0` | `sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93` | registry index digest; multi-arch |
| Object store | `rustfs/rustfs:1.0.6` | `sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a` | registry index digest; amd64 and arm64 |
| Python base (mock HTTP, kit tools) | `python:3.12-slim-trixie` | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | registry index digest; multi-arch |
| Parquet readback | `pyarrow==23.0.1` (CVE-2026-25087 fixed; was 18.1.0) | wheel SHA-256 pinned in `services/kit-tools/requirements.txt` | `pip --require-hashes --only-binary=:all:` |
| Catalog bundle | `catalog/demo-bundle.json` | file SHA-256 in `catalog/demo-bundle.json.sha256` | `scripts/verify-catalog.sh` (also checks `catalog/PROVENANCE.json`) |
| Security Catalog bundle | `catalog/security-bundle.json` | file SHA-256 in `catalog/security-bundle.json.sha256` | `scripts/verify-catalog.sh` (also checks `catalog/security-PROVENANCE.json`) |
| MCP Inspector CLI (optional; only `scripts/agent-harness-mcp-proof.sh`) | `@modelcontextprotocol/inspector@0.17.2` via `npx` | npm version pin (`KIT_MCP_INSPECTOR` overrides) | not used by `./kit`; any MCP client works with `./kit mcp` |

The LyftData image is distroless (`gcr.io/distroless/cc-debian12:nonroot`):
no shell and no curl, so readiness is polled from `kit-wait` and the CLI
helpers run the `lyftdata` binary in exec form.

The release manifest is the versioned GA path, not `release/latest/`, so the
check keeps passing after a later release moves `latest`. To move to a later
release, re-pin `compose.yaml` (image and `KIT_IMAGE_DIGEST`) from
`https://downloads.lyftdata.com/release/<tag>/RELEASE.json`, point
`scripts/verify-image-digest.sh` (or `KIT_RELEASE_URL`) at it, regenerate
`policy/community-deny-list.json` from that release's `source_commit`, and
re-run the live checks.
