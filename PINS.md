# Image and artefact pins

Every external image the kit pulls is pinned by an immutable digest. Verified on 1 Dec 2026
(SAST) with `docker buildx imagetools inspect` and a pull by digest. The two kit-built
images (`lyftdata-demo-kit/kit-tools:local` and `lyftdata-demo-kit/mock-http:local`) are built
locally by `./kit up` from this repository. They carry mutable `:local` tags, and their
reproducibility comes from the digest-pinned base images and hash-pinned Python requirements
listed below.

| Use | Reference | Digest | Verification |
|---|---|---|---|
| LyftData Server (and CLI helpers) | `ghcr.io/lyftdata/dist:v3.0.0-eap.5` | `sha256:92f9d2f592b76a3f9e97c9cd24f4d4ce43a8cde781c4682e9dd80c32b030926f` (index; linux/amd64 `sha256:31b221fc…`, linux/arm64 `sha256:81f31c29…`) | `scripts/verify-image-digest.sh`: equals `container.digest` in `https://downloads.lyftdata.com/eap/latest/RELEASE.json` (tag `v3.0.0-eap.5`, `run_docker: true`) and the registry's index digest for the tag; anonymous pull |
| Readiness probe (`kit-wait`) | `curlimages/curl:8.23.0` | `sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93` | registry index digest; multi-arch |
| Object store | `rustfs/rustfs:1.0.6` | `sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a` | registry index digest; amd64 and arm64 |
| Python base (mock HTTP, kit tools) | `python:3.12-slim-trixie` | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | registry index digest; multi-arch |
| Parquet readback | `pyarrow==18.1.0` | wheel SHA-256 pinned in `services/kit-tools/requirements.txt` | `pip --require-hashes --only-binary=:all:` |
| Catalog bundle | `catalog/demo-bundle.json` | file SHA-256 in `catalog/demo-bundle.json.sha256` | `scripts/verify-catalog.sh` (also checks `catalog/PROVENANCE.json`) |
| Eventgen (not shipped; user-supplied) | `lyftdemo eventgen` | SHA-256 in your untracked `local/eventgen-allowlist.json` | the sidecar refuses a binary whose digest is not listed there ([EVENTGEN.md](EVENTGEN.md)) |

The LyftData image is distroless (`gcr.io/distroless/cc-debian12:nonroot`):
no shell and no curl, so readiness is polled from `kit-wait` and the CLI
helpers run the `lyftdata` binary in exec form.

At GA, re-pin to `ghcr.io/lyftdata/dist:v3.0.0` from the stable release
manifest and re-run `scripts/verify-image-digest.sh` with
`KIT_RELEASE_URL` pointing at that manifest.
