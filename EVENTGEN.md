# Eventgen in the kit

`cd4-public` uses Product **eventgen** for finite, deterministic, synthetic
scenarios (`lyftdemo eventgen generate <windows|palo-alto> --scenario
<baseline|incident> --count N --seed S --output FILE --json`). Eventgen writes
JSONL locally and a receipt with the event count, category counts, byte
count, SHA-256, seed and first/last timestamps. It does not ingest into
Product.

## Distribution: pending Product

Eventgen is not distributed with this kit, in the `ghcr.io/lyftdata/dist`
image or as a public release artefact yet. How it will be distributed (a
`lyftdata` subcommand, a release artefact with a checksum in the release
manifest, or a container image), for which platforms and from which release
is an open question with LyftData Product. Until then this repository carries
no eventgen binary and no eventgen digest.

## Contract

The eventgen sidecar runs only with an eventgen binary **you supply**, verified
against a SHA-256 **you supply in an untracked local file**:

1. **Binary.** Mount it into the `eventgen` service at `/kit/bin/lyftdemo`, or
   mount it elsewhere and set `EVENTGEN_BIN` to that path. Do this in your own
   `compose.local.yaml` (gitignored; `./kit` merges it automatically):

   ```yaml
   services:
     eventgen:
       volumes:
         - /path/to/lyftdemo:/kit/bin/lyftdemo:ro
   ```

2. **Allowlist.** List the binary's SHA-256 in `local/eventgen-allowlist.json`
   in your checkout (the `local/` directory is gitignored). Set
   `EVENTGEN_ALLOWLIST` to use another path inside the container.

   ```json
   {"binaries": [{"sha256": "<sha256 of your eventgen binary>"}]}
   ```

The sidecar refuses to run, and publishes nothing, when the binary is
missing, the allowlist is missing or invalid, or the binary's SHA-256 is not
listed. The kit never substitutes stand-in rows.

## How the kit runs it

The `eventgen` service is the kit-tools image running
`tools/eventgen_feed.py`. It:

1. checks the binary against your local allowlist;
2. runs eventgen and checks the output's SHA-256 against eventgen's own
   receipt;
3. fails closed unless the parsed row count, eventgen's reported count and the
   requested count are equal and meet the manifest's `datagen.min_events`
   (`tests/test_eventgen_feed.py` proves this with a fake short output);
4. sets each event's `event.id` to `<run-id>-<index>` (keeping eventgen's id
   as `event.generator_id`) so readbacks can prove exact per-run set
   membership;
5. publishes the corpus atomically to the file drop the workflow reads, and
   records the counts and both SHA-256 values in `generator.json`.

`--pause` (the pause-to-alert beat) is not available in eventgen for 3.0.0;
`cd4-public` receipts record `pause_to_alert` as `not_implemented` (P2).
