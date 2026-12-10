"""Live Run & Trace proof for generated Splunk -> LyftData -> Axiom Jobs.

Executes inside `kit-tools` against the running local LyftData v3.0.2 container
via transient Run & Trace (`POST /api/jobs/run?capture=true`). Outputs are
replaced by capture so zero destinations are written.
"""
import copy
import json
import os
import pathlib
import sys
import urllib.request

from kitapi import Api, now_sast

from splunk_migrate.conf_parser import load_splunk_etc
from splunk_migrate.generator import GenerateOptions, build_job_spec
from splunk_migrate.model import analyze_bundle
from splunk_migrate.sample_logs import (
    NGINX_EXPECTED,
    NGINX_LINES,
    PANOS_EXPECTED,
    PANOS_LINES,
    corpus_bytes,
    corpus_sha256,
)

REPO = pathlib.Path("/kit/repo")
RUN = pathlib.Path("/kit/run")
DROP = pathlib.Path("/kit/input/splunk-migrate")
MOCK_SIEM = "http://mock-siem:8080"
SAMPLE_ETC = REPO / "fixtures" / "splunk-enterprise-sample" / "etc"


def _log(msg):
    print(f"[splunk-migrate] {msg}", file=sys.stderr)


def _write_atomic(path: pathlib.Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.part"
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    tmp.rename(path)


def _mock_siem_count():
    with urllib.request.urlopen(MOCK_SIEM + "/readback", timeout=30) as resp:
        return int(json.load(resp).get("count") or 0)


def _transient_run(api: Api, job: dict, event_limit=200):
    route = f"/api/jobs/run?time_limit=30&event_limit={event_limit}&capture=true"
    res = api.call("POST", route, dict(job, name=job["name"] + "-trace"), timeout=90)
    records = ((res or {}).get("result") or {}).get("data") or []
    events = [
        r["data"]
        for r in records
        if r.get("kind") == "event" and str(r.get("step_name", "")).startswith("output")
    ]
    warnings = [r for r in records if r.get("kind") == "warning"]
    errors = [r for r in records if r.get("kind") == "error"]
    return events, warnings, errors


def _prepare_file_replay_job(job: dict, sample_file: str, allow_js: bool):
    """Clone a generated Job for transient file-replay Run & Trace (zero network writes)."""
    adapted = copy.deepcopy(job)
    if "files" in (adapted.get("input") or {}):
        adapted["input"]["files"]["path"] = sample_file
        adapted["input"]["files"]["start-at-beginning"] = True
        adapted["input"]["files"]["stop-reading-after"] = True
        adapted["input"]["files"].pop("ignore-older-than", None)
    else:
        adapted["input"] = {
            "files": {
                "path": sample_file,
                "file-path-field": "source",
                "payload-mode": "raw",
                "max-line-size": 65536,
                "start-at-beginning": True,
                "stop-reading-after": True,
            }
        }
    skipped_js = []
    if not allow_js:
        kept_actions = []
        for act in adapted.get("actions") or []:
            if "java-script" in act:
                skipped_js.append(act["java-script"].get("description") or "java-script")
            else:
                kept_actions.append(act)
        adapted["actions"] = kept_actions
    adapted["output"] = {
        "http-post": {
            "url": MOCK_SIEM + "/ingest",
            "headers": {"Content-Type": "application/x-ndjson"},
        }
    }
    return adapted, skipped_js


def cmd_test_run(args):
    from kit import licence_info, licence_label, product_version

    api = Api()
    edition, signed = licence_info(api)
    lic_label = licence_label(edition, signed)
    ver = product_version(api)

    nginx_path = DROP / "nginx_access.log"
    panos_path = DROP / "panos_syslog.log"
    _write_atomic(nginx_path, corpus_bytes(NGINX_LINES))
    _write_atomic(panos_path, corpus_bytes(PANOS_LINES))

    bundle = load_splunk_etc(SAMPLE_ETC)
    plan = analyze_bundle(bundle, repo_root=REPO)
    opts = GenerateOptions(output_mode="axiom-ingest", ocsf=bool(args.ocsf))

    nginx_item = next(i for i in plan.inputs if i.sourcetype == "nginx:plus:access")
    panos_item = next(i for i in plan.inputs if i.sourcetype == "pan:log")

    nginx_job_raw = build_job_spec(nginx_item, opts)
    panos_job_raw = build_job_spec(panos_item, opts)

    before_siem = _mock_siem_count()

    # Case 1: Nginx migrated Job (100% declarative Rust — runs unmodified even on anonymous Community!)
    nginx_job, nginx_skipped_js = _prepare_file_replay_job(nginx_job_raw, str(nginx_path), allow_js=signed)
    nginx_events, nginx_warnings, nginx_errors = _transient_run(api, nginx_job)

    nginx_raws = [str(e.get("_raw") or "") for e in nginx_events]
    nginx_times = [e.get("_time") for e in nginx_events]
    masked_count = sum(1 for r in nginx_raws if "[REDACTED_EMAIL]" in r)
    leaked_emails = [
        bad for bad in NGINX_EXPECTED["forbidden_email_substrings"] if any(bad in r for r in nginx_raws)
    ]
    nginx_checks = [
        {
            "name": f"nullQueue dropped 4 healthchecks ({NGINX_EXPECTED['total_lines']} -> {NGINX_EXPECTED['expected_kept']})",
            "passed": len(nginx_events) == NGINX_EXPECTED["expected_kept"]
            and not any("/healthz" in r or "kube-probe/" in r for r in nginx_raws),
            "observed": len(nginx_events),
        },
        {
            "name": f"SEDCMD-mask-email substitution replaced {NGINX_EXPECTED['expected_masked_emails']} emails with 0 leaks",
            "passed": masked_count == NGINX_EXPECTED["expected_masked_emails"] and not leaked_emails,
            "observed": {"replaced": masked_count, "leaked": leaked_emails},
        },
        {
            "name": "TIME_PREFIX + TIME_FORMAT parsed all 6 timestamps to UTC RFC 3339",
            "passed": nginx_times == NGINX_EXPECTED["expected_utc_times"],
            "observed": nginx_times,
        },
        {
            "name": "Splunk metadata preserved (index=web_prod, sourcetype=nginx:plus:access, source set, temp field removed)",
            "passed": bool(nginx_events)
            and all(
                e.get("index") == NGINX_EXPECTED["expected_index"]
                and e.get("sourcetype") == NGINX_EXPECTED["expected_sourcetype"]
                and e.get("source") == str(nginx_path)
                and "_splunk_ts_raw" not in e
                for e in nginx_events
            ),
            "observed": {
                "indexes": sorted({e.get("index") for e in nginx_events}),
                "sourcetypes": sorted({e.get("sourcetype") for e in nginx_events}),
            },
        },
        {
            "name": "0 runtime errors and 0 warnings",
            "passed": len(nginx_errors) == 0 and len(nginx_warnings) == 0,
            "observed": {
                "errors": [e.get("message") for e in nginx_errors[:3]],
                "warnings": [w.get("message") for w in nginx_warnings[:3]],
            },
        },
    ]

    # Case 2: PAN-OS migrated Job (nullQueue + dynamic index routing; JS routing active on licensed editions)
    panos_job, panos_skipped_js = _prepare_file_replay_job(panos_job_raw, str(panos_path), allow_js=signed)
    panos_events, panos_warnings, panos_errors = _transient_run(api, panos_job)
    panos_raws = [str(e.get("_raw") or "") for e in panos_events]
    panos_by_index = {}
    for ev in panos_events:
        idx = ev.get("index")
        panos_by_index[idx] = panos_by_index.get(idx, 0) + 1

    panos_checks = [
        {
            "name": f"nullQueue dropped 4 routine allows ({PANOS_EXPECTED['total_lines']} -> {PANOS_EXPECTED['expected_kept']})",
            "passed": len(panos_events) == PANOS_EXPECTED["expected_kept"]
            and not any(",allow," in r for r in panos_raws),
            "observed": len(panos_events),
        },
        {
            "name": "0 runtime errors and 0 warnings",
            "passed": len(panos_errors) == 0 and len(panos_warnings) == 0,
            "observed": {
                "errors": [e.get("message") for e in panos_errors[:3]],
                "warnings": [w.get("message") for w in panos_warnings[:3]],
            },
        },
    ]
    if signed:
        panos_checks.append(
            {
                "name": "pan_route_threat_index split 3 denies -> net_firewall and 3 threats -> net_firewall_threat",
                "passed": panos_by_index == {
                    PANOS_EXPECTED["expected_default_index"]: PANOS_EXPECTED["expected_default_index_count"],
                    PANOS_EXPECTED["expected_threat_index"]: PANOS_EXPECTED["expected_threat_index_count"],
                },
                "observed": panos_by_index,
            }
        )
    else:
        panos_checks.append(
            {
                "name": "declarative Community mode kept 6 events in net_firewall (dynamic JS routing needs ./kit activate)",
                "passed": panos_by_index == {PANOS_EXPECTED["expected_default_index"]: PANOS_EXPECTED["expected_kept"]},
                "observed": panos_by_index,
            }
        )
    if args.ocsf:
        panos_checks.append(
            {
                "name": "OCSF 1.8.0 -> Axiom Portal CIM tags stamped on all 6 security events",
                "passed": bool(panos_events)
                and all(
                    (e.get("metadata") or {}).get("version") == "1.8.0"
                    and e.get("_lyftdata_ocsf_target") == "cim_net_firewall"
                    for e in panos_events
                ),
                "observed": sorted({e.get("_lyftdata_ocsf_target") for e in panos_events}),
            }
        )

    after_siem = _mock_siem_count()
    zero_writes_check = {
        "name": "Run & Trace suppressed destination writes (mock SIEM unchanged)",
        "passed": before_siem == after_siem,
        "observed": {"before": before_siem, "after": after_siem},
    }

    all_checks = nginx_checks + panos_checks + [zero_writes_check]
    passed = all(c["passed"] for c in all_checks)

    receipt = {
        "schema": "kit-splunk-migrate-test-run/v1",
        "at_sast": now_sast(),
        "product_version": ver,
        "image_digest": os.environ.get("KIT_IMAGE_DIGEST", "unknown"),
        "licence": lic_label,
        "signed_licence_active": signed,
        "ocsf_enabled": bool(args.ocsf),
        "corpora": {
            "nginx": {"path": str(nginx_path), "sha256": corpus_sha256(NGINX_LINES), **NGINX_EXPECTED},
            "panos": {"path": str(panos_path), "sha256": corpus_sha256(PANOS_LINES), **PANOS_EXPECTED},
        },
        "cases": {
            "nginx_access": {
                "job_name": nginx_job["name"],
                "events_in": len(NGINX_LINES),
                "events_out": len(nginx_events),
                "skipped_js_actions": nginx_skipped_js,
                "checks": nginx_checks,
            },
            "panos_syslog": {
                "job_name": panos_job["name"],
                "events_in": len(PANOS_LINES),
                "events_out": len(panos_events),
                "by_index": panos_by_index,
                "skipped_js_actions": panos_skipped_js,
                "checks": panos_checks,
            },
        },
        "zero_destination_writes": zero_writes_check,
        "passed": passed,
    }

    out_path = RUN / "splunk-migrate" / "test-run.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    _log(f"LyftData {ver} | Licence: {lic_label}")
    _log(
        f"Case 1 (nginx:plus:access): {len(NGINX_LINES)} in -> {len(nginx_events)} out "
        f"(4 nullQueue dropped, {masked_count} emails replaced, 6 UTC _time parsed, "
        f"{len(nginx_errors)} errors, {len(nginx_warnings)} warnings)"
    )
    _log(
        f"Case 2 (pan:log): {len(PANOS_LINES)} in -> {len(panos_events)} out "
        f"(4 routine allows dropped, indexes={panos_by_index}, "
        f"{len(panos_errors)} errors, {len(panos_warnings)} warnings)"
    )
    if not signed and panos_skipped_js:
        _log("Note: dynamic JS index routing (pan_route_threat_index) skipped on anonymous Community; run ./kit activate to prove it live too.")
    _log(f"Mock SIEM unchanged ({before_siem} -> {after_siem} rows). Receipt: run/splunk-migrate/test-run.json")
    _log(f"Live Run & Trace proof: {'PASS' if passed else 'FAIL'} ({sum(c['passed'] for c in all_checks)}/{len(all_checks)} checks)")
    if not passed:
        for c in all_checks:
            if not c["passed"]:
                _log(f"  FAIL: {c['name']} (observed={c['observed']!r})")
        sys.exit(1)


def add_splunk_migrate_commands(subparsers):
    p = subparsers.add_parser(
        "splunk-migrate-test-run",
        help="Run generated Splunk migration Jobs live through LyftData Run & Trace (outputs suppressed).",
    )
    p.add_argument("--ocsf", action="store_true", help="Also verify OCSF -> Axiom Portal CIM tags on security streams.")
    p.set_defaults(fn=cmd_test_run)
