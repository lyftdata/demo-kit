"""Entitlement gate (spec section 3.1) for every public manifest.

Live leg: create + plan + apply each manifest's workflow on the running kit.
It fails on HTTP 400 `license_feature_unsupported` (recording details.feature),
on `connector_scope_admission.kind` of `denied` or `denied_inventory_unknown`,
on any other create/plan/apply error, on more than 7 sources or 5
destinations, and on more than one Worker in the target group.

Static leg: resolve every blueprint the workflow imports and map its inputs,
outputs and actions to Product feature ids. Manifests marked community_clean
fail on any id in policy/community-deny-list.json; the others record which
deny-listed features make them Community+ (or higher).

Standalone-Job manifests (anonymous Community) are gated the same way: the
static leg maps the Job's input, output and actions to feature ids, and the
live leg creates the Job (where Product enforces licence features) and runs it
once as a transient test with outputs suppressed.

Without a signed licence only Community manifests run; Workflow manifests are
recorded as not run (they need Community+), and the verdict says so.

The result is only as strong as the licence it ran under, which is recorded.
"""
import json
import pathlib
import sys
import time
from datetime import datetime

import agent_harness
import cd4_public
import confirmed_http
import day2
import deploy
import runner
from kitapi import SAST, Api, ApiError, now_sast

REPO = pathlib.Path("/kit/repo")
RUN = pathlib.Path("/kit/run")
ACTION_FEATURES = {"script": "action-script", "java-script": "action-javascript", "infer": "action-infer"}
COMMUNITY_PLUS_FILE = "secrets/community-plus-licence"
COMMUNITY_PLUS_BLOCKER = (f"Community+ fit NOT PROVEN: needs a Community+ licence file at {COMMUNITY_PLUS_FILE} "
                          f"(./kit activate --file {COMMUNITY_PLUS_FILE}, then ./kit gate)")
RUN_DEPLOYMENT = {"quickstart-local": "kit-quickstart-local", "cd4-public": "kit-cd4-public",
                  "cd4-archive-query": "kit-cd4-public", "confirmed-http": "kit-confirmed-http",
                  "day2-gitops-quarantine": "kit-day2-quarantine"}
# Kit-owned Workflows: name -> the module that publishes it (missing_catalog_parts, publish_workflow).
KIT_WORKFLOWS = {"kit-cd4-public": cd4_public, "kit-confirmed-http-intake": confirmed_http,
                 "kit-contract-check-quarantine": day2}


def _blueprint_index(api):
    index = {}
    for item in api.get("/api/deployments/blueprints")["items"]:
        index[("blueprints", item["name"], int(item["version"]))] = item
    for item in api.get("/api/deployments/builtins/blueprints")["items"]:
        index[("builtins/blueprints", item["name"], int(item["version"]))] = item
    return index


def _workflow(api, ref):
    name, version = ref.split("@")
    for item in api.get("/api/deployments/workflows")["items"]:
        if item["name"] == name and int(item["version"]) == int(version):
            return item
    raise SystemExit(f"workflow {ref} not found")


def job_features(job, owner, found=None):
    found = {} if found is None else found
    for k in (job.get("input") or {}):
        found.setdefault(f"input-{k}", []).append(owner)
    for k in (job.get("output") or {}):
        found.setdefault(f"output-{k}", []).append(owner)
    for action in job.get("actions") or []:
        for k in action:
            if k in ACTION_FEATURES:
                found.setdefault(ACTION_FEATURES[k], []).append(owner)
    return found


# name -> (job factory, fixture writer): the gate publishes the Job's own synthetic input first.
KIT_JOBS = {"kit-latency-alerts": (agent_harness.starter_job, agent_harness.write_fixture)}


def gate_job_manifest(api, m, deny):
    result = {"manifest": m["id"], "required_edition": m["required_edition"],
              "community_clean": m.get("community_clean", False), "failures": []}
    fail = result["failures"].append
    factory, fixture = KIT_JOBS[m["job"]["name"]]
    job = factory()
    fixture()
    features = {k: sorted(set(v)) for k, v in sorted(job_features(job, job["name"]).items())}
    denied = {f: v for f, v in features.items() if f in deny}
    result["static"] = {"features": features, "community_deny_list_hits": denied}
    if result["community_clean"] and denied:
        fail(f"community_clean manifest uses deny-listed features: {sorted(denied)}")
    name = f"kit-gate-{m['id']}"
    try:
        api.post("/api/jobs/create", dict(job, name=name))
    except ApiError as exc:
        body = exc.json()
        if body.get("code") == "license_feature_unsupported" or "license_feature_unsupported" in exc.body:
            fail(f"license_feature_unsupported (feature {(body.get('details') or {}).get('feature')}) at job create")
        else:
            fail(f"job create error: {exc}")
        return result
    try:
        run = api.call("POST", "/api/jobs/run?time_limit=30&event_limit=200&capture=true",
                       dict(job, name=name + "-run"), timeout=90)
        records = ((run or {}).get("result") or {}).get("data") or []
        errors = [r.get("message") for r in records if r.get("kind") == "error"]
        result["live"] = {"job_created": name, "transient_run_records": len(records), "transient_run_errors": errors}
        if errors:
            fail(f"transient run errors: {errors[:3]}")
    except ApiError as exc:
        fail(f"transient run error: {exc}")
    finally:
        try:
            api.call("DELETE", f"/api/jobs/delete?job_name={name}"
                     f"&created_before_timestamp_milliseconds={int(time.time() * 1000) + 60000}")
        except ApiError as exc:
            result.setdefault("cleanup_errors", []).append(str(exc))
    return result


def features_of(api, ref):
    index = _blueprint_index(api)
    found = {}
    for imp in (_workflow(api, ref).get("manifest") or {}).get("imports", []):
        path = imp.split(" as ")[0]
        kind, rest = path.rsplit("/", 1)
        name, version = rest.split("@")
        item = index.get((kind, name, int(version)))
        if item is None:
            found.setdefault("unresolved-import", []).append(path)
            continue
        for node in (item.get("definition") or {}).get("nodes", []):
            job_features(node.get("job") or {}, name, found)
    return {k: sorted(set(v)) for k, v in sorted(found.items())}


def gate_manifest(api, m, deny):
    result = {"manifest": m["id"], "required_edition": m["required_edition"],
              "community_clean": m.get("community_clean", False), "failures": []}
    fail = result["failures"].append
    try:
        if m["workflow"]["owner"] == "kit":
            owner = KIT_WORKFLOWS[m["workflow"]["ref"].split("@")[0]]
            missing = owner.missing_catalog_parts(api)
            if missing:
                fail("missing Catalog parts: " + ", ".join(missing))
                return result
            ref = owner.publish_workflow(api)
        else:
            ref = m["workflow"]["ref"]
        result["workflow"] = ref
        features = features_of(api, ref)
        denied = {f: v for f, v in features.items() if f in deny}
        result["static"] = {"features": features, "community_deny_list_hits": denied}
        if "unresolved-import" in features:
            fail(f"unresolved imports: {features['unresolved-import']}")
        if result["community_clean"] and denied:
            fail(f"community_clean manifest uses deny-listed features: {sorted(denied)}")

        deploy.ensure_group(api)
        deploy.remove_named(api, RUN_DEPLOYMENT[m["id"]])
        runner.retire_drops()
        name = f"kit-gate-{m['id']}"
        deploy.remove_named(api, name)
        try:
            dep_id, plan, report = deploy.create_plan_apply(api, name, ref)
        except ApiError as exc:
            body = exc.json()
            if body.get("code") == "license_feature_unsupported" or "license_feature_unsupported" in exc.body:
                feature = (body.get("details") or {}).get("feature")
                fail(f"license_feature_unsupported (feature {feature}) at {str(exc).split(':')[0]}")
            else:
                fail(f"create/plan/apply error: {exc}")
            return result
        admission = plan.get("connector_scope_admission") or {}
        group = plan.get("worker_group") or {}
        result["live"] = {"deployment_id": dep_id, "plan_hash": plan.get("plan_hash"),
                          "connector_scope_admission": {k: admission.get(k) for k in ("kind", "status", "projected", "source_limit", "destination_limit", "code")},
                          "plan_warnings": plan.get("warnings"), "apply_warnings": (report or {}).get("report", {}).get("warnings"),
                          "applied_jobs": len((report or {}).get("report", {}).get("applied_jobs", [])),
                          "worker_group_members": group.get("member_count")}
        if admission.get("kind") in ("denied", "denied_inventory_unknown"):
            fail(f"connector_scope_admission.kind = {admission.get('kind')}")
        projected = admission.get("projected") or {}
        if (projected.get("sources") or 0) > 7 or (projected.get("destinations") or 0) > 5:
            fail(f"source/destination ceiling exceeded: {projected}")
        if group.get("member_count") != 1:
            fail(f"expected a single built-in Worker, group has {group.get('member_count')}")
        deploy.remove_named(api, name)
    except ApiError as exc:
        fail(f"API error: {exc}")
    except SystemExit as exc:   # e.g. the connector ceiling, from deploy.create_plan_apply
        fail(str(exc))
    return result


def cmd_gate(_args):
    from kit import licence_info, licence_label
    api = Api()
    edition, signed = licence_info(api)
    label = licence_label(edition, signed)
    policy = json.loads((REPO / "policy/community-deny-list.json").read_text())
    deny = set(policy["feature_ids"])
    manifests = [json.loads(p.read_text()) for p in sorted((REPO / "manifests").glob("*.json"))]
    if signed:
        # Start from a clean slate: every kit scenario's run deployment holds connector slots.
        for name in sorted(set(RUN_DEPLOYMENT.values())):
            deploy.remove_named(api, name)
    results = []
    for m in manifests:
        if "job" in m:
            results.append(gate_job_manifest(api, m, deny))
        elif signed:
            results.append(gate_manifest(api, m, deny))
        else:
            results.append({"manifest": m["id"], "required_edition": m["required_edition"], "failures": [],
                             "not_run": "needs a signed licence (Workflows and the Catalog): ./kit activate"})
    passed = all(not r["failures"] for r in results)
    not_run = [r["manifest"] for r in results if r.get("not_run")]
    doc = {"schema": "kit-entitlement-gate/v1", "at_sast": now_sast(), "licence": label,
           "community_plus_fixture": "proven by this run" if label == "Community+" else COMMUNITY_PLUS_BLOCKER,
           "deny_list": {k: policy[k] for k in ("source_tag", "source_commit", "source_sha256")},
           "passed": passed, "complete": not not_run, "not_run": not_run, "results": results}
    path = RUN / f"gate-{datetime.now(SAST).strftime('%Y%m%dT%H%M%S')}.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    scope = f" (partial: {', '.join(not_run)} not run without a signed licence)" if not_run else ""
    print(f"Entitlement gate: {'PASS' if passed else 'FAIL'}{scope} under licence: {label}")
    for r in results:
        if r.get("not_run"):
            print(f"  {r['manifest']} ({r['required_edition']}): NOT RUN: {r['not_run']}")
            continue
        hits = sorted((r.get("static") or {}).get("community_deny_list_hits", {}))
        live = (r.get("live") or {}).get("connector_scope_admission", {}).get("kind")
        if "job_created" in (r.get("live") or {}):
            live = "standalone Job created + transient run"
        state = "PASS" if not r["failures"] else "FAIL: " + "; ".join(r["failures"])
        print(f"  {r['manifest']} ({r['required_edition']}): {state}; admission {live}; "
              f"Community deny-list features: {', '.join(hits) or 'none'}")
    if label != "Community+":
        print(f"  {COMMUNITY_PLUS_BLOCKER}")
    print(f"  receipt {path.name}")
    sys.exit(0 if passed else 1)


def add_gate_command(sub):
    sub.add_parser("gate").set_defaults(fn=cmd_gate)
