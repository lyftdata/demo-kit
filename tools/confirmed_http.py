"""confirmed-http: answer an HTTP caller only when a record store has the data (R1, confirmed delivery).

A kit-owned three-step Workflow, kit-confirmed-http-intake:
  gate    HTTP Server on :3392 POST /orders, response.mode wait-for-workflow, 8 s deadline -> 503, Retry-After in the
          header allowlist. JavaScript authenticates (demo token), validates the JSON and classifies the request, then
          routes it: accept (order.created) or reply (401 / 400 / 204).
  accept  builds the record, calls the demo record store (fsync before 201) and answers through response-complete:
          202 with archived: true and the store's sha256, or 503 with Retry-After: 5 when the store's write times out.
  reply   response-complete with the computed status and body.
The record store (services/record-store) is a demo system-of-record, not a LyftData component.

./kit run confirmed-http publishes and deploys the Workflow, sends the seven requests in
fixtures/confirmed-http/requests.json (switching the store's stall mode where a row needs it), reads the store back and
writes a receipt. The deployment stays up afterwards, so you can send your own requests to 127.0.0.1:3392 (or the .env CONFIRMED_HTTP_PORT).
"""
import json
import os
import pathlib
import time
import urllib.error
import urllib.request
from datetime import datetime

import cd4_public
import deploy
import receipts
from kitapi import SAST, Api

WORKFLOW = "kit-confirmed-http-intake"
DEPLOYMENT = "kit-confirmed-http"
LISTEN = "0.0.0.0:3392"
PATH = "/orders"
INTAKE_URL = "http://lyftdata:3392/orders"   # from the kit-tools container
HOST_INTAKE = f"127.0.0.1:{os.environ.get('CONFIRMED_HTTP_PORT', '3392')}"   # from the host (.env CONFIRMED_HTTP_PORT)
STORE = "http://record-store:8080"
DEMO_BEARER = "demo-token-0000"                 # obviously-demo bearer token, never a real credential
DEADLINE_SECONDS = 8
HANG_DRAIN_SECONDS = 25                        # the store's hang (20 s) plus margin, before the readback
FIXTURE = pathlib.Path("/kit/repo/fixtures/confirmed-http/requests.json")
CH_IN = {"worker-channel": {"worker-channel-name": "in"}}
CH_OUT = {"worker-channel": {"worker-channel-name": "out"}}

GATE_JS = r"""
function transform(event) {
  var headers = event.headers || {};
  var body = event.body;
  var receivedAt = new Date().toISOString();
  Object.keys(event).forEach(function (k) { delete event[k]; });
  event.received_at = receivedAt;
  // 1. Authenticate before the payload is parsed or acted on.
  if (headers["authorization"] !== "Bearer DEMO_BEARER") {
    event.outcome = "unauthorized"; event.route = "reply";
    event.response_status = 401;
    event.response_body = JSON.stringify({ error: "unauthorized" });
    return event;
  }
  // 2. Validate the JSON contract.
  var order = null;
  try { order = JSON.parse(body); } catch (e) { order = null; }
  if (!order || typeof order !== "object" || Array.isArray(order) ||
      typeof order.type !== "string" || typeof order.id !== "string") {
    event.outcome = "malformed"; event.route = "reply";
    event.response_status = 400;
    event.response_body = JSON.stringify({ error: "malformed payload" });
    return event;
  }
  // 3. Ignore event types this intake does not handle.
  if (order.type !== "order.created") {
    event.outcome = "ignored"; event.route = "reply"; event.event_type = order.type;
    event.response_status = 204;
    event.response_body = "";
    return event;
  }
  // 4. Accept: the accept step stores it and computes the 202.
  var amount = Number(order.amount) || 0;
  event.outcome = "accepted"; event.route = "accept";
  event.event_id = order.id;
  event.event_type = order.type;
  event.disposition = amount >= 1000 ? "manual_review" : "auto_approve";
  event.order = order;
  return event;
}
""".replace("DEMO_BEARER", DEMO_BEARER)

ACCEPT_PREPARE_JS = r"""
function transform(event) {
  event.record_json = JSON.stringify({ event_id: event.event_id, event_type: event.event_type,
    disposition: event.disposition, received_at: event.received_at, order: event.order });
  return event;
}
"""

ACCEPT_RESPOND_JS = r"""
function transform(event) {
  var receipt = event.store_receipt || {};
  delete event.record_json;
  if (receipt.stored === true) {
    event.outcome = "accepted";
    event.response_status = 202;
    event.response_body = JSON.stringify({
      accepted: true, event_id: event.event_id, disposition: event.disposition,
      archived: true, duplicate: receipt.duplicate === true,
      record_sha256: receipt.sha256 || null, fsync_ms: receipt.fsync_ms || null, archived_at: receipt.fsynced_at || null });
    event.response_headers = {};
    return event;
  }
  var retryAfter = String(receipt.retry_after_seconds || 5);
  event.outcome = "store_unavailable";
  event.response_status = 503;
  event.response_headers = { "Retry-After": retryAfter };
  event.response_body = JSON.stringify({ error: "record store unavailable, retry later",
    event_id: event.event_id, retry_after_seconds: Number(retryAfter) });
  return event;
}
"""


def _js(description, source):
    return {"java-script": {"description": description, "merge": "overwrite", "timeout-ms": 500,
                            "memory-limit-bytes": 4194304, "source": source.strip()}}


def jobs():
    """The three Jobs: gate, accept, reply."""
    gate = {
        "name": "kit-confirmed-http-gate",
        "description": "Order intake: hold the caller's connection, authenticate, validate and route each POST /orders.",
        "input": {"http-server": {
            "address": LISTEN, "path": PATH, "accepted-methods": ["POST"],
            "response": {"mode": "wait-for-workflow", "timeout-seconds": DEADLINE_SECONDS, "timeout-status-code": 503,
                         "timeout-body": '{"error":"processing timeout"}',
                         "body-max-bytes": 65536, "response-header-allowlist": ["retry-after"]}}},
        "actions": [_js("Authenticate, validate and route the request; compute the reply for rejected and ignored "
                        "requests.", GATE_JS)],
        "output": CH_OUT,
    }
    accept = {
        "name": "kit-confirmed-http-accept",
        "description": "Store the accepted order in the record store, then answer 202, or 503 with Retry-After.",
        "input": CH_IN,
        "actions": [
            _js("Build the record.", ACCEPT_PREPARE_JS),
            {"call": {"description": "Store the record durably (fsync before 201) in the demo record store.",
                      "runner": "http", "timeout": "15s", "retry": {"max-attempts": 1},
                      "http": {"method": "post", "url": f"{STORE}/records",
                               "headers": {"Content-Type": "application/json"},
                               "body": "${record_json}", "timeout": "15s",
                               "expected-status": [200, 201, 503]},
                      "response": {"payload": "object", "response-field": "store_receipt"}}},
            _js("Compute the 202 body from the store's receipt, or a 503 with Retry-After.", ACCEPT_RESPOND_JS),
        ],
        "output": {"response-complete": {"status-code-field": "response_status", "content-type": "application/json",
                                         "headers-field": "response_headers",
                                         "body": {"field": {"field": "response_body"}}}},
    }
    reply = {
        "name": "kit-confirmed-http-reply",
        "description": "Answer unauthorized, malformed and ignored requests with their computed status and body.",
        "input": CH_IN,
        "output": {"response-complete": {"status-code-field": "response_status", "content-type": "application/json",
                                         "body": {"field": {"field": "response_body"}}}},
    }
    return gate, accept, reply


def missing_catalog_parts(_api):
    return []   # kit-owned parts only


def publish_workflow(api):
    """Create (or reuse) the three kit blueprints and the Workflow; return 'name@version'."""
    gate, accept, reply = jobs()

    def up(job, display, role, has_in, has_out):
        return cd4_public.upsert_blueprint(api, job["name"], display, job["description"], job, {}, role, has_in,
                                           has_out, manifest_id="confirmed-http", catalog_kind="integration")

    refs = {"gate": up(gate, "Confirmed intake: gate", "source", False, True),
            "accept": up(accept, "Confirmed intake: accept", "destination", True, False),
            "reply": up(reply, "Confirmed intake: reply", "destination", True, False)}
    c = lambda n: f"channel:kit-confirmed-{n}"  # noqa: E731
    imports = [f"blueprints/{ref} as {step}" for step, ref in refs.items()]
    steps = [
        {"id": "gate", "uses": "gate", "out": {"accept": c("accept"), "reply": c("reply")},
         "dispatch": {"mode": "conditional", "router-field": "route",
                      "routes": {"accept": ["accept"], "reply": ["reply"]}, "default": ["reply"]}},
        {"id": "accept", "uses": "accept", "in": c("accept")},
        {"id": "reply", "uses": "reply", "in": c("reply")},
    ]
    summary = ("Confirmed intake: hold the HTTP caller until the order is in the record store; 202 only after the "
               "store's fsync receipt, 503 with Retry-After when it cannot confirm.")
    labels = {"category": "demo-kit", "manifest": "confirmed-http"}
    prior = cd4_public._latest(api.get("/api/deployments/workflows")["items"], WORKFLOW)
    if prior and prior.get("published"):
        m = prior.get("manifest") or {}
        if m.get("imports") == imports and m.get("steps") == steps:
            return f"{WORKFLOW}@{prior['version']}"
    version = int(prior["version"]) + 1 if prior else 1
    manifest = {"workflow": WORKFLOW, "version": version, "display_name": "Confirmed intake (gate, accept, reply)",
                "summary": summary, "labels": labels, "imports": imports, "steps": steps}
    api.post("/api/deployments/workflows", {"name": WORKFLOW, "version": version, "summary": summary,
                                            "description": summary, "manifest": manifest, "labels": labels,
                                            "status": "draft", "published": False})
    api.post(f"/api/deployments/workflows/{WORKFLOW}/{version}/publish")
    return f"{WORKFLOW}@{version}"


# ------------------------------------------------------------------ runner

def _store(method, route, body=None, timeout=10):
    req = urllib.request.Request(STORE + route, method=method, headers={"Content-Type": "application/json"},
                                 data=None if body is None else json.dumps(body).encode())
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read() or b"null")


def stall(mode):
    return _store("POST", "/stall", {"mode": mode})


def send(auth, body, timeout=20):
    """POST one request to the intake; returns status, retry_after, body and elapsed ms."""
    req = urllib.request.Request(INTAKE_URL, method="POST", data=body.encode(),
                                 headers={"Authorization": auth, "Content-Type": "application/json"})
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, headers, raw = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        status, headers, raw = exc.code, exc.headers, exc.read()
    elapsed = round((time.monotonic() - started) * 1000, 1)
    text = raw.decode(errors="replace")
    try:
        parsed = json.loads(text) if text else None
    except ValueError:
        parsed = None
    return {"status": status, "retry_after": headers.get("Retry-After"), "body": text, "json": parsed,
            "elapsed_ms": elapsed}


def host_curl(auth, body):
    """The same request as a learner would send it from the host."""
    return (f"curl -i -X POST http://{HOST_INTAKE}{PATH} -H 'Authorization: {auth}' "
            f"-H 'Content-Type: application/json' -d '{body}'")


def fixture(run_stamp, path=FIXTURE):
    doc = json.loads(pathlib.Path(path).read_text())
    rows = []
    for r in doc["requests"]:
        order_id = f"ord-{run_stamp}-{r['n']:04d}"
        rows.append(dict(r, order_id=order_id, body=r["body"].replace("{order_id}", order_id)))
    return rows


def _label(status, retry_after):
    return f"{status}" + (f" Retry-After: {retry_after}" if retry_after else "")


def _log(msg):
    print(f"[kit] {msg}", flush=True)


def evaluate(rows, outcomes, listing, stamp):
    """Receipt checks from the sent rows, their outcomes and the store's listing."""
    run_rows = [x for x in listing["records"] if x["record_id"].startswith(f"ord-{stamp}-")]
    stored_ids = [x["record_id"] for x in run_rows]
    want_stored = {r["order_id"] for r in rows if r["expect"]["stored"]}
    by_id = {x["record_id"]: x for x in run_rows}
    accepted = [o for o in outcomes if o["status"] == 202]
    confirmed = all((o.get("json") or {}).get("archived") is True and o["order_id"] in by_id
                    and (o.get("json") or {}).get("record_sha256") == by_id[o["order_id"]]["sha256"]
                    for o in accepted)
    checks = []
    for o in outcomes:
        exp = o["expected"]
        tail = (f" with Retry-After: {exp['retry_after']}" if exp["retry_after"]
                else (" without Retry-After" if exp["status"] == 503 else ""))
        checks.append(receipts.check(f"request {o['n']} ({o['label']}) -> {exp['status']}{tail}", o["ok"],
                                     {"status": o["status"], "retry_after": o["retry_after"],
                                      "elapsed_ms": o["elapsed_ms"]}))
    checks += [
        receipts.check("202 bodies carry archived: true and the record store's sha256", bool(accepted) and confirmed,
                       {o["order_id"]: (o.get("json") or {}).get("record_sha256") for o in accepted}),
        receipts.check("record store rows for this run = 2, exact order-id set, no duplicates",
                       set(stored_ids) == want_stored and len(stored_ids) == len(set(stored_ids)) == 2,
                       sorted(stored_ids)),
        receipts.check("no request received 202 unless its record is in the record store",
                       all(o["order_id"] in by_id for o in accepted), len(accepted)),
    ]
    return checks, run_rows


def cmd_run(_args):
    from runner import command_doc
    api = Api()
    stamp = datetime.now(SAST).strftime("%Y%m%dT%H%M%S")
    run_id = f"confirmed-http-{stamp}"
    command = command_doc(api, "confirmed-http", {"run_id": run_id, "workflow": WORKFLOW, "deployment": DEPLOYMENT,
                                                  "intake": f"{HOST_INTAKE}{PATH}", "record_store": STORE})
    _log(f"record store: {_store('GET', '/health')['label']}")
    deploy.ensure_group(api)
    ref = publish_workflow(api)
    deploy.remove_named(api, DEPLOYMENT)
    dep_id, plan, _report = deploy.create_plan_apply(api, DEPLOYMENT, ref)
    deploy.wait_ready(api, dep_id)
    admission = plan.get("connector_scope_admission") or {}
    _log(f"{ref} deployed as {DEPLOYMENT} (id {dep_id}): {len(deploy.job_names(plan))} jobs, listener ready")

    rows = fixture(stamp)
    outcomes = []
    stall("off")
    _log(f"{'#':>2}  {'request':<22} {'expected':<20} {'got':<20} {'ms':>6}")
    for r in rows:
        stall(r["stall"])
        got = send(r["auth"], r["body"])
        exp = r["expect"]
        ok = got["status"] == exp["status"] and got["retry_after"] == exp["retry_after"]
        outcomes.append(dict(n=r["n"], label=r["label"], order_id=r["order_id"], stall=r["stall"],
                             curl=host_curl(r["auth"], r["body"]), expected=exp, ok=ok, **got))
        _log(f"{r['n']:>2}  {r['label']:<22} {_label(exp['status'], exp['retry_after']):<20} "
             f"{_label(got['status'], got['retry_after']):<20} {got['elapsed_ms']:>6.0f}  {'ok' if ok else 'MISMATCH'}")
    stall("off")
    _log(f"waiting {HANG_DRAIN_SECONDS} s for request 7's stalled store write to end before the readback")
    time.sleep(HANG_DRAIN_SECONDS)

    listing = _store("GET", "/records")
    checks, run_rows = evaluate(rows, outcomes, listing, stamp)
    destination = {"record_store": {"label": listing["label"], "rows_this_run": len(run_rows), "records": run_rows},
                   "requests": [{k: o[k] for k in ("n", "label", "order_id", "stall", "status", "retry_after",
                                                   "elapsed_ms", "body", "curl")} for o in outcomes]}
    flow = {"deployment_id": dep_id, "workflow": ref, "jobs": deploy.job_names(plan),
            "connector_scope_admission": {k: admission.get(k) for k in ("kind", "status", "projected",
                                                                         "source_limit", "destination_limit")}}
    generator = {"kind": "kit-fixture", "fixture": "fixtures/confirmed-http/requests.json", "requests": len(rows),
                 "order_id_prefix": f"ord-{stamp}-"}
    lines = [f"{o['n']}. {o['label']}: {_label(o['status'], o['retry_after'])} ({o['elapsed_ms']:.0f} ms)"
             for o in outcomes]
    lines += [f"Record store ({listing['label']}): {len(run_rows)} rows this run: "
              f"{', '.join(sorted(x['record_id'] for x in run_rows))}",
              "Known 3.0.2 gap, disclosed: the 503 at the listener deadline carries no Retry-After.",
              f"The deployment {DEPLOYMENT} stays up: send your own requests to http://{HOST_INTAKE}{PATH}."]
    ok = receipts.write(run_id, command, generator, flow, destination, checks, lines)
    raise SystemExit(0 if ok else 1)


def add_confirmed_http_run(sub):
    sub.add_parser("run-confirmed-http").set_defaults(fn=cmd_run)
