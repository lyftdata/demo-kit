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

The result is only as strong as the licence it ran under, which is recorded.
"""
import json
import pathlib
import sys
from datetime import datetime

import cd4_public
import deploy
import runner
from kitapi import SAST, Api, ApiError, now_sast

REPO = pathlib.Path("/kit/repo")
RUN = pathlib.Path("/kit/run")
ACTION_FEATURES = {"script": "action-script", "java-script": "action-javascript", "infer": "action-infer"}
RUN_DEPLOYMENT = {"quickstart-local": "kit-quickstart-local", "cd4-public": "kit-cd4-public"}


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
            job = node.get("job") or {}
            for k in (job.get("input") or {}):
                found.setdefault(f"input-{k}", []).append(name)
            for k in (job.get("output") or {}):
                found.setdefault(f"output-{k}", []).append(name)
            for action in job.get("actions") or []:
                for k in action:
                    if k in ACTION_FEATURES:
                        found.setdefault(ACTION_FEATURES[k], []).append(name)
    return {k: sorted(set(v)) for k, v in sorted(found.items())}


def gate_manifest(api, m, deny):
    result = {"manifest": m["id"], "required_edition": m["required_edition"],
              "community_clean": m.get("community_clean", False), "failures": []}
    fail = result["failures"].append
    try:
        if m["workflow"]["owner"] == "kit":
            missing = cd4_public.missing_catalog_parts(api)
            if missing:
                fail("missing Catalog parts: " + ", ".join(missing))
                return result
            ref = cd4_public.publish_workflow(api)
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
    return result


def cmd_gate(_args):
    from kit import licence_info, licence_label
    api = Api()
    edition, signed = licence_info(api)
    label = licence_label(edition, signed)
    policy = json.loads((REPO / "policy/community-deny-list.json").read_text())
    deny = set(policy["feature_ids"])
    manifests = [json.loads(p.read_text()) for p in sorted((REPO / "manifests").glob("*.json"))]
    results = [gate_manifest(api, m, deny) for m in manifests]
    passed = all(not r["failures"] for r in results)
    doc = {"schema": "kit-entitlement-gate/v1", "at_sast": now_sast(), "licence": label,
           "community_plus_fixture": "pending (spec 9.3): this run does not prove Community+ fit unless the licence above is Community+",
           "deny_list": {k: policy[k] for k in ("source_tag", "source_commit", "source_sha256")},
           "passed": passed, "results": results}
    path = RUN / f"gate-{datetime.now(SAST).strftime('%Y%m%dT%H%M%S')}.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"Entitlement gate: {'PASS' if passed else 'FAIL'} under licence: {label}")
    for r in results:
        hits = sorted((r.get("static") or {}).get("community_deny_list_hits", {}))
        live = (r.get("live") or {}).get("connector_scope_admission", {}).get("kind")
        state = "PASS" if not r["failures"] else "FAIL: " + "; ".join(r["failures"])
        print(f"  {r['manifest']} ({r['required_edition']}): {state}; admission {live}; "
              f"Community deny-list features: {', '.join(hits) or 'none'}")
    print(f"  Community+ fixture pending; receipt {path.name}")
    sys.exit(0 if passed else 1)


def add_gate_command(sub):
    sub.add_parser("gate").set_defaults(fn=cmd_gate)
