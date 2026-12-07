# Catalog bundle

`demo-bundle.json` is a genuine LyftData Catalog bundle (bundle schema 1),
built by the Catalog repository's tooling from the `v3-first-proof` cohort:

- `workflow:quickstart-file-store-roundtrip@3` — Quickstart: Observability
  Cost Control;
- `blueprint:quickstart-sample-telemetry-source@1`;
- `blueprint:quickstart-observability-decision@1`.

It needs LyftData 3.0.0 or later. `./kit up` imports it with
`lyftdata deployments catalog import --file catalog/demo-bundle.json --json`
and records the result in `run/bootstrap-receipt.json`, asserting that
`disabled_incompatible` and `skipped` are empty, `missing_features` is absent
or empty, and `created + updated + unchanged` equals the bundle's item count
for each kind. A re-import reports every item `unchanged`. A local `--file`
import does not verify a Portal signature.

`PROVENANCE.json` records the source revision, cohort, build command,
`bundle_id` (content-addressed, stable across rebuilds) and the file SHA-256.
The file SHA-256 changes on every rebuild because the bundle embeds its build
time, so the shipped file is pinned by `demo-bundle.json.sha256`.
`scripts/verify-catalog.sh` checks both.

The security parts used by `cd4-public` are not in this bundle; they join
once a licence decision allows redistributing them.
