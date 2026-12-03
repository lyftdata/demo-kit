# LyftData Demo-in-a-Box

A single-host, local LyftData demo: the official LyftData container image with
its built-in Worker, a preloaded Catalog bundle, a generic mock SIEM, a mock
webhook and a local S3-compatible object store. Everything binds to
`127.0.0.1`. All demo data is synthetic.

Status on LyftData `v3.0.1` (GA; P1 is not complete; see [Known limits](#known-limits)):

| Manifest | Status |
|---|---|
| `quickstart-local` | **P1-ready** |
| `cd4-public` | **Preview: conservation proven; pause-to-alert beat pending P2** |
| `cd1-lite` | **Blocked:** needs the public security Catalog bundle (Portal R1) |
| `cd3-lite` | **Blocked:** needs Product eventgen `--pause` (post-3.0.0) |

## Requirements

- Docker Engine with Compose v2 and `buildx`, 5 GiB free disk, and `python3`
  on the host (used only to generate local secrets).
- Network access to pull the pinned images ([PINS.md](PINS.md)).

## First run

```sh
./kit up          # preflight, start the stack, sign in, ask you to accept the EULA
./kit activate    # paste a Community+ licence or Portal activation token (stdin)
                  # or: ./kit activate --file PATH
./kit run quickstart-local
```

`./kit up` checks the pinned image digest against the LyftData release
manifest and the registry, checks the Catalog bundle against its SHA-256, and
generates a random admin password and object-store keys in `secrets/`
(mode 0600, gitignored). Sign in to the UI at <http://127.0.0.1:3300> as
`admin` with the password in `secrets/admin-password`.

Workflows and the Catalog need a signed licence. Anonymous Community Edition
runs standalone Jobs only, so the first run includes activating the free
self-serve **Community+** licence. Nothing licence-related is stored in this
repository, and `./kit activate` never prints what you paste.

## Commands

| Command | What it does |
|---|---|
| `./kit up` | Preflight, start LyftData, mock SIEM, mock webhook and object store, wait for liveness, sign in the CLI, import the Catalog bundle (when licensed) |
| `./kit activate [--file PATH]` | Activate a licence or Portal activation token, then import the Catalog bundle |
| `./kit run quickstart-local` | Deploy the Catalog Quickstart, read its file-store output back, write a receipt |
| `./kit run cd4-public [--count N] [--seed S]` | Preview. Deploy the firewall reduction demo, feed it Product eventgen data (`N` ≥ the manifest's `min_events`), read every destination back, write a receipt |
| `./kit gate` | Entitlement gate: create and apply every public manifest |
| `./kit status` | Containers, licence edition and receipts |
| `./kit down` | Stop everything; keep state, archive, mock readback and receipts |
| `./kit reset --yes` | Remove the base kit containers and only the volumes `compose.yaml` declares (an explicit allowlist). It runs against `compose.yaml` alone, so nothing `compose.local.yaml` adds is touched |

## Manifests

| Manifest | Status | Flow | Edition |
|---|---|---|---|
| `quickstart-local` | P1-ready | Catalog `quickstart-file-store-roundtrip@3`: timer sample telemetry → cost-control decision → archive or retain JSONL file | Community+ (Workflow and Catalog) |
| `cd4-public` | Preview: conservation proven; pause-to-alert beat pending P2 | PAN-OS JSON file drop → OCSF normalise → topology → clone to Parquet archive → reduction classify → protected guard → retained to mock SIEM, filtered to an accounting file | Community+ (JavaScript, Lua `let`, `s3` output) |
| `cd1-lite` | Blocked (no manifest yet) | Seven-source coordinated security scenario | Community+; needs the public security Catalog bundle (Portal R1) |
| `cd3-lite` | Blocked (no manifest yet) | Silence, volume and missing-field monitors to the mock webhook | Needs Product eventgen `--pause` (post-3.0.0) |

Each run writes `run/<run-id>/` inside the `run-receipts` volume:
`command.json`, `generator.json`, `flow.json` (Product counters),
`destination.json` (rows read back from each destination), `checks.json` and
a presenter `receipt.txt`. Read them with
`docker compose run --rm kit-tools status` or by mounting the volume.
`cd4-public` asserts that eventgen's requested, reported and parsed counts
are equal and meet the manifest minimum, `generated = retained + filtered`,
archive = generated and mock SIEM = retained, with exact per-run event-id set
equality. Its receipt always carries
`"pause_to_alert": {"status": "not_implemented", "phase": "P2"}`: the
pause-to-alert beat is not proven by this kit yet.

## Mock services

**Mock SIEM (generic HTTP)** and **mock webhook** are the same small receiver
(`services/mock-http`). They do not imitate any vendor API.

- `POST /ingest` with one JSON object, a JSON array or NDJSON returns
  `200 {"accepted": N, "rejected": M}`.
- `GET /readback` returns `{"count": N, "rows": [...]}`.

## Entitlement gate

`./kit gate` creates and applies every manifest. It fails on HTTP 400
`license_feature_unsupported`, on `connector_scope_admission.kind` of `denied`
or `denied_inventory_unknown`, on any other create/plan/apply error, on more
than 7 sources or 5 destinations, or on more than one Worker. It also maps each
imported blueprint's inputs, outputs and actions to Product feature ids and
checks them against `policy/community-deny-list.json`, which
`scripts/generate-community-policy.py` generates from Product's feature policy
at the pinned release commit. The snapshot lists only connector feature keys
(`input-`, `output-`, `action-` and `auth-`), the keys a manifest can use;
other feature keys are out of scope for manifest gating. The gate records the licence it ran under; only
a run under a Community+ licence proves Community+ fit.

## Known limits

- **Community+ fit is not proven yet.** The CI Community+ licence fixture is
  pending. Development runs use an Enterprise evaluation licence and every
  receipt says so.
- **Eventgen is not publicly distributed yet.** `cd4-public` needs Product
  eventgen; see [EVENTGEN.md](EVENTGEN.md). The kit never substitutes
  synthetic stand-in rows.
- **The security Catalog parts that `cd4-public` uses are not publicly
  downloadable yet.** Until they are, `cd4-public` stops with the list of
  missing parts.
- **Pause-to-alert is pending (P2).** It needs Product eventgen `--pause`,
  which is post-3.0.0. `cd4-public` receipts record it as `not_implemented`.
- **`cd1-lite` and `cd3-lite` are blocked** (public security Catalog bundle;
  eventgen `--pause`).
- `quickstart-local` stops its deployment after three timer events so the
  counts are final; the deployment stays visible in the UI.

## Repository layout

- `LICENSE` — Apache License 2.0.
- `compose.yaml` — services, all images pinned by digest.
- `kit` — the control script.
- `catalog/` — the Catalog bundle, its SHA-256 pin and provenance.
- `manifests/`, `schema/` — public manifests and their schemas.
- `policy/` — the generated Community deny-list snapshot.
- `services/` — mock HTTP receiver and the kit tools image.
- `tools/` — the runner, eventgen feed and gate (run inside `kit-tools`).
- `scripts/` — image digest, bundle and hygiene checks.
- `tests/` — eventgen fail-closed test and reset-scope test.

Local-only files are gitignored and never committed: `.env`, `secrets/`,
`compose.local.yaml` (development overlay) and `local/` (for example
`local/eventgen-allowlist.json`, see [EVENTGEN.md](EVENTGEN.md)).

## Checks

```sh
scripts/hygiene-check.sh --self-test   # planted samples in every encoding must be caught
scripts/hygiene-check.sh               # release gate: worktree, index and every reachable commit
python3 -I -m unittest discover -s tests
tests/test-reset-scope.sh              # needs Docker; uses a throwaway Compose project
```

The hygiene gate looks for private host paths, non-public LyftData hosts,
internal domain suffixes, token and key shapes and committed local-only files.
It decodes JSON and Unicode escapes, percent-encoding, HTML entities, escaped
slashes and base64, and joins adjacent string literals, before matching. Run it
before every commit and before any push.

## Licence

This repository is licensed under the [Apache License 2.0](LICENSE). The
LyftData Server image it pulls is not part of this repository; it is licensed
separately under the LyftData End User Licence Agreement, which `./kit up`
asks you to accept.
