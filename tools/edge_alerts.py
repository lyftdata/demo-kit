"""edge-alerts: place a Workflow on a group of edge Workers and fire it through a governed Trigger (E2).

Needs external Workers (Growth+, Enterprise or an Enterprise evaluation) and at least one edge Worker from
./kit edge up. Builds, all kit-owned:
  group       kit-edge-workers, static, the named edge Workers
  Workflow    kit-edge-alert-routing: trigger_handler (internal-messages, tag kit.edge.alert.drill) -> normalize ->
              fan-out (clone) -> mock SIEM (http-post) and mock webhook (http-post)
  deployment  kit-edge-alert-routing, placed on the group; kept across runs, moved with a Proposal if the group changes
  Trigger     kit_edge_alert_drill -> the deployed trigger_handler Job; published for MCP; admins and users may invoke;
              older revisions are deactivated so one revision is active
  viewer      demo.viewer (role viewer; password in secrets/demo-viewer-password, 0600, written by ./kit)
./kit run edge-alerts then invokes the Trigger over MCP as admin (scripts/mcp_drill.py), reads both mocks back for the
run marker (exactly 1 SIEM row and 1 webhook), checks that the viewer cannot invoke it (HTTP 403) and writes a receipt.
"""
import json
import time
import urllib.error
import urllib.request

import cd4_public
import deploy
import receipts
from kitapi import ORIGIN, SECRETS, Api, ApiError, wait_for

GROUP = "kit-edge-workers"
WORKFLOW = "kit-edge-alert-routing"
DEPLOYMENT = "kit-edge-alert-routing"
TRIGGER = "kit_edge_alert_drill"
TAG = "kit.edge.alert.drill"
VIEWER = "demo.viewer"
SIEM_URL = "http://mock-siem:8080/ingest"
WEBHOOK_URL = "http://mock-webhook:8080/ingest"
CH_IN = {"worker-channel": {"worker-channel-name": "in"}}
CH_OUT = {"worker-channel": {"worker-channel-name": "out"}}


def jobs():
    handler = {
        "name": "kit-edge-alert-trigger-handler",
        "description": "Receives the governed alert-drill Trigger and turns its parameters into one alert record.",
        "input": {"internal-messages": {"filter-tag": TAG}},
        "actions": [{"add": {"description": "Map the Trigger parameters onto the alert.", "overwrite": True,
                             "output-fields": {
                                 "alert_id": "${message_data.job_event.params.run_id||kit-edge-alert-drill}",
                                 "severity": "${message_data.job_event.params.severity||medium}",
                                 "source": "${message_data.job_event.params.source||synthetic-drill}",
                                 "kit_demo": "edge-alerts", "synthetic": "true"}}},
                    {"remove": {"description": "Keep only the alert record.", "fields": [],
                                "regex-fields": ["^(alert_id|severity|source|kit_demo|synthetic)$"],
                                "remove-on-regex-mismatch": True}}],
        "output": CH_OUT,
    }
    normalize = {
        "name": "kit-edge-alert-normalize",
        "description": "Adds the normalised severity, source and the routing Worker's view of the alert.",
        "input": CH_IN,
        "actions": [{"add": {"description": "Normalised alert fields.",
                             "output-fields": {"alert_severity": "${severity||medium}",
                                               "alert_source": "${source||unknown}", "alert_normalized": "true"}}}],
        "output": CH_OUT,
    }
    post = lambda url: {"http-post": {"url": url, "headers": {"Content-Type": "application/json"},  # noqa: E731
                                      "retry": {"count": 3, "pause": "1s"}}}
    siem = {"name": "kit-edge-alert-siem-sink", "description": "Delivers each alert to the kit's mock SIEM.",
            "input": CH_IN, "output": post(SIEM_URL)}
    webhook = {"name": "kit-edge-alert-webhook-sink", "description": "Notifies the kit's mock webhook of each alert.",
               "input": CH_IN, "output": post(WEBHOOK_URL)}
    return handler, normalize, siem, webhook


def edge_workers(api, names):
    workers = api.get("/api/workers/list")["workers"]
    status = {s["worker_id"]: s for s in api.get("/api/workers/status")}
    found = {w["name"]: w["worker"] for w in workers if w.get("name") in names}
    missing = [n for n in names if n not in found or status.get(found[n], {}).get("status") != "Connected"]
    if missing:
        raise SystemExit(f"[kit] edge Worker(s) not connected: {', '.join(missing)}. Start them: ./kit edge up NAME")
    return found


def ensure_group(api, names):
    groups = api.get("/api/deployments/groups").get("groups", [])
    if not any((g.get("group") or g).get("name") == GROUP for g in groups):
        api.post("/api/deployments/groups", {"name": GROUP, "kind": "static", "members": list(names),
                                             "desired_replicas_default": 1})
    return next((g.get("group") or g) for g in api.get("/api/deployments/groups")["groups"]
                if (g.get("group") or g).get("name") == GROUP)


def publish_workflow(api):
    handler, normalize, siem, webhook = jobs()

    def up(job, display, role, has_in, has_out):
        return cd4_public.upsert_blueprint(api, job["name"], display, job["description"], job, {}, role, has_in,
                                           has_out, manifest_id="edge-alerts", catalog_kind="integration")

    refs = {"trigger_handler": up(handler, "Alert drill Trigger handler", "source", False, True),
            "normalize": up(normalize, "Alert normaliser", "transform", True, True),
            "siem": up(siem, "Mock SIEM alert sink", "destination", True, False),
            "webhook": up(webhook, "Mock webhook alert sink", "destination", True, False)}
    c = lambda n: f"channel:kit-edge-alerts-{n}"  # noqa: E731
    imports = [f"blueprints/{ref} as {step}" for step, ref in refs.items()]
    imports.append("builtins/blueprints/builtin-fanout@2 as fanout")
    steps = [
        {"id": "trigger_handler", "uses": "trigger_handler", "out": c("raw")},
        {"id": "normalize", "uses": "normalize", "in": c("raw"), "out": c("normalized")},
        {"id": "fanout", "uses": "fanout", "in": c("normalized"),
         "out": {"siem": c("siem"), "webhook": c("webhook")}, "dispatch": {"mode": "clone"}},
        {"id": "siem", "uses": "siem", "in": c("siem")},
        {"id": "webhook", "uses": "webhook", "in": c("webhook")},
    ]
    summary = "Edge alert routing: a governed Trigger's alert, normalised and sent to the SIEM and the webhook."
    labels = {"category": "demo-kit", "manifest": "edge-alerts"}
    prior = cd4_public._latest(api.get("/api/deployments/workflows")["items"], WORKFLOW)
    if prior and prior.get("published"):
        m = prior.get("manifest") or {}
        if m.get("imports") == imports and m.get("steps") == steps:
            return f"{WORKFLOW}@{prior['version']}"
    version = int(prior["version"]) + 1 if prior else 1
    manifest = {"workflow": WORKFLOW, "version": version, "display_name": "Edge alert routing", "summary": summary,
                "labels": labels, "imports": imports, "steps": steps}
    api.post("/api/deployments/workflows", {"name": WORKFLOW, "version": version, "summary": summary,
                                            "description": summary, "manifest": manifest, "labels": labels,
                                            "status": "draft", "published": False})
    api.post(f"/api/deployments/workflows/{WORKFLOW}/{version}/publish")
    return f"{WORKFLOW}@{version}"


def move_to_group(api, dep_id, group_id):
    """Move a deployment to another group in place: a Proposal, approved, then applied (the supported move)."""
    proposal = api.post(f"/api/deployments/{dep_id}/proposals",
                        {"target_group_id": group_id, "summary": f"Move {DEPLOYMENT} to {GROUP}"})
    pid = proposal.get("id") or proposal.get("proposal_id")
    api.post(f"/api/deployments/proposals/{pid}/approve")
    api.post(f"/api/deployments/proposals/{pid}/apply")
    return pid


def deploy_on_group(api, group, ref):
    """Keep one deployment on the edge group: reuse it, move it with a Proposal if the group changed, else create it.

    A Proposal moves a deployment between groups but cannot change its Workflow version, so a new Workflow version
    still gets a fresh deployment."""
    name, version = ref.split("@")
    wf_id = next(w["id"] for w in api.get("/api/deployments/workflows")["items"]
                 if w.get("name") == name and str(w.get("version")) == version)
    existing = deploy.deployments_named(api, DEPLOYMENT)
    keep = next((d for d in existing if d.get("workflow_id") == wf_id), None)
    for d in existing:
        if d is not keep:
            deploy.remove(api, d["id"])
    if keep and keep.get("target_group_id") != group["id"]:
        move_to_group(api, keep["id"], group["id"])
    if not keep:
        keep = api.post("/api/deployments", {"name": DEPLOYMENT, "workflow_ref": ref, "target_group_id": group["id"],
                                             "desired_state": {}})
    plan = api.post("/api/deployments/plan", {"deployment_id": keep["id"]})
    api.post("/api/deployments/apply", {"deployment_id": keep["id"], "plan_hash": plan["plan_hash"]})
    status = deploy.wait_ready(api, keep["id"], timeout=240)
    return keep["id"], plan, status


def trigger_revisions(api):
    listed = api.get("/api/triggers") or []
    listed = listed if isinstance(listed, list) else listed.get("triggers", [])
    return sorted((t for t in listed if t.get("slug") == TRIGGER), key=lambda t: t.get("revision", 0), reverse=True)


def deactivate_superseded(api):
    """Only the newest revision runs; deactivate the older active ones so the Triggers page lists one active."""
    revs = trigger_revisions(api)
    for t in revs[1:]:
        if t.get("is_active"):
            api.post(f"/api/triggers/{TRIGGER}/deactivate", {"revision": t["revision"], "tenant_id": "default"})


def publish_trigger(api, dep_id):
    target = f"trigger_handler-kit-edge-alert-trigger-handler--d{dep_id}"
    existing = trigger_revisions(api)
    spec = {"slug": TRIGGER, "tenant_id": "default", "display_name": "Edge alert drill",
            "description": "Synthetic alert drill for the kit's edge alert routing: one alert to the SIEM and the webhook.",
            "parameter_schema": {"type": "object", "properties": {"run_id": {"type": "string"},
                                                                  "severity": {"type": "string"},
                                                                  "source": {"type": "string"}},
                                 "required": ["run_id", "severity", "source"], "additionalProperties": False},
            "target_job_name": target, "target_message_tag": TAG,
            "publication": {"mcp": True, "ui_admin": True, "ui_user": False},
            "invoke_policy": {"allow_admin": True, "allow_user": True, "per_user_invocation_window_seconds": 10}}
    if existing:
        if existing[0].get("target_job_name") != target or not existing[0].get("is_active"):
            api.post(f"/api/triggers/{TRIGGER}/revise", spec)
    else:
        api.post("/api/triggers/publish", spec)
    deactivate_superseded(api)
    return target


VIEWER_TENANT = "kit-demo"


def ensure_viewer(api):
    """A read-only demo user. 3.0.2 requires a non-admin user to belong to one non-default tenant, so the viewer is
    scoped to the demo tenant kit-demo (as the lab's viewer was); the receipt records the 403's exact reason."""
    password = (SECRETS / "demo-viewer-password").read_text().strip()
    tenants = {t.get("tenant_id") for t in (api.get("/api/tenants") or [])}
    if VIEWER_TENANT not in tenants:
        api.post("/api/tenants", {"tenant_id": VIEWER_TENANT, "display_name": "Kit demo",
                                  "description": "Demo tenant for the kit's read-only viewer"})
    users = api.get("/api/users/list") or []
    if not any(u.get("username") == VIEWER for u in users):
        api.post("/api/users/create", {"username": VIEWER, "fullname": "Demo Viewer", "password": password,
                                       "roles": ["viewer"], "tenant_ids": [VIEWER_TENANT]})
    return password


def cmd_setup(args):
    api = Api()
    names = args.workers or ["edge-02"]
    found = edge_workers(api, names)
    group = ensure_group(api, list(found.values()))   # static members are Worker ids (auto-enrolled ids are UUIDs)
    ref = publish_workflow(api)
    dep_id, plan, status = deploy_on_group(api, group, ref)
    target = publish_trigger(api, dep_id)
    ensure_viewer(api)
    totals = status.get("totals") or {}
    print(json.dumps({"group": GROUP, "members": found, "workflow": ref, "deployment_id": dep_id,
                      "jobs": len(deploy.job_names(plan)), "ready": totals.get("ready_assignments"),
                      "drift": totals.get("drifted_assignments"), "trigger": TRIGGER, "target_job": target}))


def _login(username, password):
    req = urllib.request.Request(ORIGIN + "/api/tokens/create", method="POST",
                                 headers={"Content-Type": "application/json", "x-lyftdata-tenant": "default"},
                                 data=json.dumps({"username": username, "password": password,
                                                  "responseType": "text"}).encode())
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read().decode()
    try:
        doc = json.loads(raw)
        return doc.get("access_token") or doc.get("token")
    except ValueError:
        return raw.strip()


def viewer_invoke_status(password):
    token = _login(VIEWER, password)
    req = urllib.request.Request(ORIGIN + f"/api/triggers/{TRIGGER}/invoke", method="POST",
                                 headers={"Content-Type": "application/json", "x-lyftdata-tenant": "default",
                                          "Authorization": "Bearer " + token},
                                 data=json.dumps({"parameters": {"run_id": "viewer-attempt", "severity": "high",
                                                                 "source": "viewer"}}).encode())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()[:300]
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()[:300]


def cmd_readback(args):
    from runner import MOCK_SIEM, MOCK_WEBHOOK
    api = Api()
    run_id = args.run_id
    command = command_doc_e2(api, run_id)

    def rows(base):
        with urllib.request.urlopen(base + "/readback", timeout=30) as resp:
            return [r for r in json.load(resp)["rows"] if run_id in json.dumps(r)]

    def landed():
        s, w = rows(MOCK_SIEM), rows(MOCK_WEBHOOK)
        return (s, w) if s and w else None
    try:
        siem, hook = wait_for(landed, args.timeout, interval=2, what="the drill alert at the SIEM and the webhook")
    except SystemExit:
        siem, hook = rows(MOCK_SIEM), rows(MOCK_WEBHOOK)
    time.sleep(3)
    siem, hook = rows(MOCK_SIEM), rows(MOCK_WEBHOOK)
    code, body = viewer_invoke_status((SECRETS / "demo-viewer-password").read_text().strip())
    dep = max(deploy.deployments_named(api, DEPLOYMENT), key=lambda d: d["id"])
    status = api.get(f"/api/deployments/{dep['id']}/status")
    totals = status.get("totals") or {}
    assignments = ((status.get("listener_readiness") or {}).get("details") or {}).get("assignments") or []
    names = {w["worker"]: w.get("name") for w in api.get("/api/workers/list")["workers"]}
    record = next(g for g in api.get("/api/deployments/groups")["groups"] if (g.get("group") or g).get("name") == GROUP)
    members = set(record.get("members") or (record.get("group") or {}).get("members") or [])
    placement = {a.get("job_name"): names.get(a.get("worker_id"), a.get("worker_id")) for a in assignments}
    on_group = bool(assignments) and all(a.get("worker_id") in members for a in assignments)
    checks = [
        receipts.check("deployment on the edge group is ready with 0 drift",
                       totals.get("ready_assignments") == totals.get("desired_assignments") and
                       not totals.get("drifted_assignments"), totals),
        receipts.check("every job is placed on the edge group's Workers", on_group, placement),
        receipts.check("one admin invocation gives exactly 1 SIEM row", len(siem) == 1, len(siem)),
        receipts.check("and exactly 1 webhook", len(hook) == 1, len(hook)),
        receipts.check("the viewer cannot invoke the Trigger (HTTP 403)", code == 403, {"status": code, "body": body}),
    ]
    lines = [f"Deployment {DEPLOYMENT} (id {dep['id']}) on group {GROUP}: {totals.get('ready_assignments')}/"
             f"{totals.get('desired_assignments')} ready, {totals.get('drifted_assignments')} drift; jobs on "
             f"{', '.join(sorted(set(placement.values())))}",
             f"Trigger {TRIGGER} invoked over MCP as admin (run {run_id}): SIEM rows {len(siem)}, webhooks {len(hook)}",
             f"Viewer {VIEWER} direct invoke: HTTP {code} {body[:90]}"]
    ok = receipts.write(f"edge-alerts-{run_id.split('-')[-1]}", command,
                        {"kind": "governed-trigger", "trigger": TRIGGER, "run_marker": run_id},
                        {"deployment_id": dep["id"], "group": GROUP, "totals": totals, "placement": placement},
                        {"mock_siem": siem, "mock_webhook": hook, "viewer_invoke": {"status": code, "body": body}},
                        checks, lines)
    raise SystemExit(0 if ok else 1)


def command_doc_e2(api, run_id):
    import os
    from datetime import datetime
    from kit import licence_info, licence_label, product_version
    from kitapi import SAST
    edition, signed = licence_info(api)
    return {"scenario": "edge-alerts", "status": "ready", "status_label": "edge alert routing with a governed Trigger",
            "product_version": product_version(api), "image_digest": os.environ.get("KIT_IMAGE_DIGEST", "unknown"),
            "kit_revision": receipts.kit_revision(), "licence": licence_label(edition, signed),
            "started_sast": datetime.now(SAST).isoformat(timespec="seconds"), "run_id": run_id}


def add_edge_alerts_commands(sub):
    p = sub.add_parser("edge-alerts-setup")
    p.add_argument("workers", nargs="*")
    p.set_defaults(fn=cmd_setup)
    p = sub.add_parser("edge-alerts-readback")
    p.add_argument("--run-id", required=True)
    p.add_argument("--timeout", type=int, default=90)
    p.set_defaults(fn=cmd_readback)
