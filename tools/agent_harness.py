"""agent-harness: a zero-credential drafting loop for an MCP-connected agent (Proof A).

Runs on anonymous Community Edition (no licence, no sign-up, no credentials):
standalone Jobs, Run & Trace, the built-in Worker and MCP only.

`./kit run agent-harness` stages two things and changes nothing else:

1. A synthetic, deterministic JSONL fixture of checkout-API request logs in
   the input drop (`/kit/input/agent-harness/requests.jsonl`, readable by
   LyftData and by the kit's MCP server at the same path). Half-way through,
   the producer rolled out schema v2: `latency_ms` (a number) became
   `duration_ms` (a string). That is the drift.
2. A saved (not deployed) starter standalone Job, `kit-latency-alerts`, that
   forwards slow requests (latency over 500 ms) to the mock SIEM. It uses
   declarative actions only. It was written for schema v1, so it silently
   drops every slow v2 request.

It then runs the starter Job once as a transient test (Run & Trace; the
output is replaced by a capture, so nothing reaches the mock SIEM) and prints
how many breaches the fixture holds against how many the starter Job emits.
The agent's job is to close that gap; see the README's agent workflow.
"""
import hashlib
import json
import pathlib
import random
import sys
import urllib.request
from datetime import datetime, timezone

from kitapi import Api, ApiError, now_sast

JOB = "kit-latency-alerts"
DROP = "/kit/input/agent-harness"
FIXTURE = f"{DROP}/requests.jsonl"
THRESHOLD_MS = 500
SEED = 20261207
ROWS_PER_SCHEMA = 20
BASE_EPOCH = 1798761600  # 2027-01-01T00:00:00Z; fixed so the fixture is byte-for-byte reproducible
MOCK_SIEM = "http://mock-siem:8080"
RUN = pathlib.Path("/kit/run")
ROUTES = ["/api/cart", "/api/checkout", "/api/payment", "/api/orders", "/api/inventory"]


def fixture_rows(seed=SEED):
    """Deterministic rows: ROWS_PER_SCHEMA in schema v1, then the same number in schema v2."""
    rng = random.Random(seed)
    rows = []
    for i in range(2 * ROWS_PER_SCHEMA):
        v2 = i >= ROWS_PER_SCHEMA
        # Breaches at fixed positions so the expected counts never depend on the RNG.
        slow = i % 5 == 3 or (v2 and i % 5 == 1)
        latency = rng.randint(620, 1900) if slow else rng.randint(40, 380)
        ts = BASE_EPOCH + i * 7
        row = {
            "ts": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "service": "checkout-api",
            "route": ROUTES[i % len(ROUTES)],
            "status": 503 if slow and i % 2 else 200,
            "request_id": f"req-{seed % 10000:04d}-{i:03d}",
            "synthetic": True,
        }
        if v2:
            row["schema_version"] = 2
            row["duration_ms"] = str(latency)          # renamed field, and now a string
        else:
            row["schema_version"] = 1
            row["latency_ms"] = latency
        rows.append(row)
    return rows


def expected(rows):
    def latency(r):
        return int(r["latency_ms"]) if "latency_ms" in r else int(r["duration_ms"])
    breaches = [r["request_id"] for r in rows if latency(r) > THRESHOLD_MS]
    v1 = [r["request_id"] for r in rows if r["schema_version"] == 1 and latency(r) > THRESHOLD_MS]
    return {"rows": len(rows), "breaches": len(breaches), "breaches_v1": len(v1),
            "breaches_v2": len(breaches) - len(v1), "breach_ids": breaches}


def starter_job():
    """Written for schema v1. Declarative actions only (no Lua or JavaScript)."""
    return {
        "name": JOB,
        "description": "Forward slow checkout-API requests (latency over 500 ms) to the mock SIEM. "
                       "Starter version written for producer schema v1.",
        "input": {"files": {"path": f"{DROP}/*.jsonl", "payload-mode": "json",
                            "start-at-beginning": True, "stop-reading-after": True}},
        "actions": [
            {"convert": {"description": "latency_ms as a number.",
                         "conversions": [{"field": "latency_ms", "conversion": "num"}]}},
            {"filter": {"description": "Keep only latency breaches.",
                        "how": {"expression": f"latency_ms ~= nil and latency_ms > {THRESHOLD_MS}"}}},
            {"add": {"description": "Alert fields for the SIEM.", "output-fields": {
                "alert": "latency-breach", "threshold_ms": str(THRESHOLD_MS), "kit_demo": "agent-harness"}}},
        ],
        "output": {"http-post": {"url": MOCK_SIEM + "/ingest", "headers": {"Content-Type": "application/json"},
                                 "retry": {"count": 3, "pause": "1s"}}},
    }


def siem_rows():
    with urllib.request.urlopen(MOCK_SIEM + "/readback", timeout=30) as resp:
        data = json.load(resp)
    return [r for r in data["rows"] if r.get("kit_demo") == "agent-harness"]


def test_run(api, job, event_limit=200):
    """Transient Run & Trace run; the http-post output is replaced by a capture."""
    route = f"/api/jobs/run?time_limit=30&event_limit={event_limit}&capture=true"
    return api.call("POST", route, dict(job, name=job["name"] + "-test"), timeout=90)


def captured(result):
    """(output events, warnings) from a transient run's inline records."""
    records = ((result or {}).get("result") or {}).get("data") or []
    events = [r["data"] for r in records if r.get("kind") == "event" and str(r.get("step_name", "")).startswith("output")]
    warnings = [r for r in records if r.get("kind") == "warning"]
    return events, warnings


def _receipt(name, doc):
    path = RUN / "agent-harness"
    path.mkdir(parents=True, exist_ok=True)
    (path / name).write_text(json.dumps(doc, indent=2) + "\n")
    return path / name


def write_fixture():
    """Publish the deterministic fixture atomically; returns (rows, payload bytes)."""
    rows = fixture_rows()
    payload = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows).encode()
    drop = pathlib.Path(DROP)
    drop.mkdir(parents=True, exist_ok=True)
    part = drop / ".requests.jsonl.part"
    part.write_bytes(payload)
    part.chmod(0o644)
    part.rename(FIXTURE)
    return rows, payload


def cmd_stage(_args):
    rows, payload = write_fixture()
    exp = expected(rows)
    api = Api()
    if any(j.get("job_name") == JOB for j in api.get("/api/jobs/status") or []):
        log(f"{JOB} is already deployed: its runs may have reached the mock SIEM. For a clean run: "
            "./kit reset --yes, then ./kit up.")
    job = starter_job()
    try:
        api.post("/api/jobs/create", job)
        saved = "created"
    except ApiError as exc:
        if exc.status not in (400, 409, 422):
            raise
        api.post("/api/jobs/update", job)
        saved = "reset to the starter version"
    before = len(siem_rows())
    events, warnings = captured(test_run(api, job))
    after = len(siem_rows())
    from kit import licence_info, licence_label
    doc = {"schema": "kit-agent-harness-stage/v1", "at_sast": now_sast(),
           "licence": licence_label(*licence_info(api)),
           "fixture": {"path": FIXTURE, "sha256": hashlib.sha256(payload).hexdigest(), "seed": SEED,
                       "synthetic": True, **exp},
           "starter_job": {"name": JOB, "saved": saved, "deployed": False, "declarative_only": True},
           "starter_test_run": {"alerts": len(events), "warnings": len(warnings),
                                "first_warning": warnings[0].get("message") if warnings else None,
                                "mock_siem_rows_before": before, "mock_siem_rows_after": after}}
    path = _receipt("stage.json", doc)
    log(f"Licence: {doc['licence']}")
    log(f"Fixture {FIXTURE}: {exp['rows']} synthetic requests, {exp['breaches']} over {THRESHOLD_MS} ms "
        f"({exp['breaches_v1']} in schema v1, {exp['breaches_v2']} after the producer's v2 rename).")
    log(f"Starter job {JOB} ({saved}; not deployed). Test run: {len(events)} alerts, {len(warnings)} warnings "
        f"({doc['starter_test_run']['first_warning']!r}). It misses {exp['breaches'] - len(events)} breaches.")
    log(f"Mock SIEM unchanged by the test run ({before} -> {after} rows). Receipt: run/agent-harness/{path.name}")
    log("Next: connect your agent with ./kit mcp and follow the README's agent workflow.")


def cmd_verify(_args):
    """Step 4: read the mock SIEM back and compare it with the fixture's breaches."""
    exp = expected(fixture_rows())
    rows = siem_rows()
    ids = [r.get("request_id") for r in rows]
    want = set(exp["breach_ids"])
    checks = [
        {"name": f"every breach reached the mock SIEM ({exp['breaches']})", "passed": want <= set(ids),
         "observed": {"missing": sorted(want - set(ids))}},
        {"name": "no non-breach rows", "passed": set(ids) <= want, "observed": sorted(set(ids) - want)},
        {"name": "no duplicates", "passed": len(ids) == len(set(ids)), "observed": len(ids) - len(set(ids))},
        {"name": "latency_ms is a number on every alert", "passed": bool(rows) and all(
            isinstance(r.get("latency_ms"), (int, float)) for r in rows), "observed": None},
    ]
    api = Api()
    from kit import licence_info, licence_label
    doc = {"schema": "kit-agent-harness-verify/v1", "at_sast": now_sast(),
           "licence": licence_label(*licence_info(api)), "readback": "http://mock-siem:8080/readback",
           "mock_siem_rows": len(rows), "expected_breaches": exp["breaches"], "checks": checks,
           "passed": all(c["passed"] for c in checks)}
    path = _receipt("verify.json", doc)
    log(f"Mock SIEM: {len(rows)} agent-harness alerts; fixture breaches: {exp['breaches']}.")
    for c in checks:
        log(f"  {'PASS' if c['passed'] else 'FAIL'}: {c['name']}")
    log(f"{'PASS' if doc['passed'] else 'FAIL'}; receipt run/agent-harness/{path.name}")
    sys.exit(0 if doc["passed"] else 1)


def log(msg):
    print(f"[kit] {msg}", file=sys.stderr, flush=True)


def add_harness_commands(sub):
    p = sub.add_parser("agent-harness")
    p.add_argument("--verify", action="store_true", help="read the mock SIEM back (step 4)")
    p.set_defaults(fn=lambda a: cmd_verify(a) if a.verify else cmd_stage(a))
