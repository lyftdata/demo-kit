# Synthetic data in the kit

Every event the kit sends is **synthetic**, invented by code in this
repository (Apache License 2.0) from a fixed seed. No real network, user,
host or vendor log was used, and nothing is downloaded. The kit no longer
uses or supports an external event generator; earlier versions needed
Product eventgen, which is not publicly distributed.

## `cd4-public`: synthetic PAN-OS JSON (`tools/panos_synth.py`)

- **Deterministic.** The same `--seed` and `--count` give byte-identical JSONL;
  the receipt records the corpus SHA-256 (`corpus_sha256`).
  `tests/test_synthetic_data.py` pins the default corpus (240 events, seed 7).
- **Shape.** ECS-style PAN-OS JSON, the shape the Catalog normaliser reads.
  Addresses come from RFC 1918 and the RFC 5737 documentation ranges, and
  every event carries `labels.synthetic: true`.
- **Two feeds.** Events alternate between two synthetic firewalls,
  `fw-edge-01` and `fw-dc-01`.
- **Mix.** Chosen to exercise the reduction classifier, so some events are
  retained and some are not:

  | Kind | Share | Expected disposition |
  |---|---:|---|
  | Traffic allow | 45% | not retained (`routine_allowed_traffic`, aggregate candidate) |
  | GlobalProtect latency | 10% | not retained (`routine_vpn_latency`) |
  | Traffic deny or drop | 10% | retained (`policy_retain`) |
  | GlobalProtect logon | 10% | retained (`policy_retain`) |
  | URL | 10% | retained (`policy_retain`) |
  | Threat | 10% | retained and protected (`protected_match`) |
  | WildFire | 5% | retained and protected (`protected_match`) |

  The generator records its expected retained count, and the receipt checks
  that the mock SIEM received exactly that many.

### How a run publishes it

`./kit run cd4-public` (the `feed` step in `tools/runner.py`):

1. sets each event's `event.id` to `<run-id>-<index>` (keeping the generator's
   id as `event.generator_id`) so readbacks can prove exact per-run set
   membership;
2. publishes half of each feed in small batch files, atomically (write a
   `.part` file, then rename to `*.jsonl`), to the file drop the Workflow
   watches;
3. **silence beat:** pauses `fw-dc-01` while `fw-edge-01` keeps sending one
   event a second, polls the mock webhook until the silence monitor's alert
   for `fw-dc-01` arrives (or a timeout), and records the pause and alert
   times;
4. resumes `fw-dc-01` with the rest of its events.

Every event is published exactly once, so `generated = retained + filtered`
holds for the whole run. `generator.json` records the seed, counts per kind
and feed, both SHA-256 values and the `pause_to_alert` result.

## `agent-harness`: synthetic request logs (`tools/agent_harness.py`)

40 checkout-API request logs from a fixed seed: 20 in schema v1
(`latency_ms`, a number) and 20 in schema v2 (`duration_ms`, a string), with
12 requests over 500 ms at fixed positions. `./kit run agent-harness` writes
it to `/kit/input/agent-harness/requests.jsonl` and records its SHA-256.
