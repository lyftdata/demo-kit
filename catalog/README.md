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

`security-bundle.json` holds the three security blueprints `cd4-public`
uses: `security-siem-panos-normalize@2` (PAN-OS JSON to OCSF 1.8.0, keeping
the original record in `unmapped.source`), `security-siem-topology-enrich@1`
(synthetic topology labels) and `security-siem-reduction-classify@2`
(reason-coded reduction). It is built from the same Catalog revision with a
three-item cohort; `security-PROVENANCE.json` records how, and
`security-bundle.json.sha256` pins the file. `./kit activate` imports both
bundles and records `run/bootstrap-receipt-security-bundle.json`.
