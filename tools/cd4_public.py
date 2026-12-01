"""cd4-public: firewall telemetry with accountable reduction.

Catalog parts normalise PAN-OS JSON to OCSF, add synthetic topology context
and classify each event for reduction. Kit-owned parts keep protected events,
route retained and non-retained events, deliver retained events to the mock
SIEM (generic HTTP), archive every event to the local object store as
Parquet, and write the filtered events to an accounting file.
"""
import json

from kitapi import ApiError

WORKFLOW = "kit-cd4-public"
GROUP = "kit-builtin"
DROP_DIR = "/kit/input/cd4-public"
FILTERED_LOG = "/tmp/kit/cd4-public/filtered.jsonl"
SIEM_URL = "http://mock-siem:8080/ingest"
ARCHIVE = {"bucket": "kit-archive", "endpoint": "http://object-store:9000", "region": "us-east-1",
           "prefix": "cd4-public/"}
SECRET_SCOPE = "kit"

CATALOG_PARTS = {
    "security-siem-panos-replay-source": 2,
    "security-siem-panos-normalize": 2,
    "security-siem-topology-enrich": 1,
    "security-siem-reduction-classify": 2,
}

CH_IN = {"worker-channel": {"worker-channel-name": "in"}}
CH_OUT = {"worker-channel": {"worker-channel-name": "out"}}


def _disposition_filter(name, description, pattern):
    return {
        "name": name, "description": description, "input": CH_IN,
        "actions": [
            {"script": {"description": "Expose the reduction disposition for the native filter.",
                        "let": {"_kit_disposition": "reduction ~= nil and reduction.disposition or 'none'"}}},
            {"filter": {"description": description, "how": {"patterns": {"_kit_disposition": pattern}}}},
            {"remove": {"fields": ["_kit_disposition"]}},
        ],
        "output": CH_OUT,
    }


def kit_blueprints():
    """name -> (display, summary, job, params, role, has_in, has_out)."""
    guard = {
        "name": "kit-protected-guard",
        "description": "Keeps protected classes and ATT&CK matches regardless of the reduction class.",
        "input": CH_IN,
        "actions": [
            {"script": {"description": "Mark protected records.", "let": {
                "_kit_protected": "class_uid == 2004 or (attacks ~= nil and #attacks > 0)"}}},
            {"add": {"condition": "_kit_protected", "overwrite": True, "output-fields": {
                "reduction.disposition": "retain", "reduction.reason_code": "protected_match"}}},
            {"remove": {"fields": ["_kit_protected"]}},
        ],
        "output": CH_OUT,
    }
    retain = _disposition_filter("kit-retain-filter", "Keep retained events.", "^retain$")
    nonretain = _disposition_filter("kit-nonretain-filter", "Keep filter and aggregate candidates for accounting.",
                                    "^(filter|aggregate)$")
    siem = {
        "name": "kit-mock-siem-sink",
        "description": "Delivers retained OCSF events as acknowledged NDJSON to the mock SIEM (generic HTTP).",
        "input": CH_IN, "actions": [],
        "output": {"http-post": {
            "url": SIEM_URL, "headers": {"Content-Type": "application/x-ndjson"},
            "batch": {"fixed-size": 100, "max-bytes": 900000, "timeout": "1s", "wrap-as-json": False},
            "acknowledgement": {"accepted-count-pointer": "/accepted", "failed-count-pointer": "/rejected",
                                "max-response-bytes": 65536, "expected-count": "ndjson"},
            "retry": {"count": 3, "pause": "1s"}}},
    }
    prune = ("function prune(o){if(Array.isArray(o)){return o.map(prune).filter(function(v){return v!==undefined&&v!==null&&"
             "!(typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===0);});}if(o&&typeof o==='object'){"
             "var k=Object.keys(o);for(var i=0;i<k.length;i++){var v=prune(o[k[i]]);"
             "if(v===undefined||v===null||(typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===0)"
             "||(Array.isArray(v)&&v.length===0)){delete o[k[i]];}else{o[k[i]]=v;}}return o;}return o;}"
             "function transform(event){return prune(event);}")
    archive = {
        "name": "kit-archive-sink",
        "description": "Full-fidelity OCSF archive to the local object store as Parquet, partitioned by day and hour.",
        "input": CH_IN,
        "actions": [
            {"java-script": {"description": "Drop empty objects and arrays (Parquet cannot encode an empty struct).",
                             "merge": "overwrite", "timeout-ms": 300, "memory-limit-bytes": 4194304, "source": prune}},
            {"time": {"description": "Day partition from the event time.", "input-field": "metadata.original_time",
                      "input-formats": ["default_iso", "%Y-%m-%dT%H:%M:%S%.fZ"], "output-field": "lake_dt",
                      "output-format": "%Y-%m-%d", "output-timezone": "UTC"}},
            {"time": {"description": "Hour partition from the event time.", "input-field": "metadata.original_time",
                      "input-formats": ["default_iso", "%Y-%m-%dT%H:%M:%S%.fZ"], "output-field": "lake_hour",
                      "output-format": "%H", "output-timezone": "UTC"}},
        ],
        "output": {"s3": {
            "bucket-name": ARCHIVE["bucket"], "endpoint": ARCHIVE["endpoint"], "region": ARCHIVE["region"],
            "access-key": "{{ archive_access_key }}", "secret-key": "{{ archive_secret_key }}",
            "object-name": {"name": ARCHIVE["prefix"] + "ocsf/dt=${lake_dt}/hour=${lake_hour}/part-${stat|_BATCH_NUMBER}"},
            "guid-suffix": ".parquet",
            "batch": {"mode": "fixed", "fixed-size": 2000, "timeout": "10s"},
            "preprocessors": ["parquet"],
            "retry": {"count": 5, "pause": "2s"}}},
    }
    keys = {"archive_access_key": {"description": "Object-store access key (secret reference)."},
            "archive_secret_key": {"description": "Object-store secret key (secret reference)."}}
    return {
        "kit-protected-guard": ("Protected reduction guard", guard["description"], guard, {}, "classifier", True, True),
        "kit-retain-filter": ("Retained events", retain["description"], retain, {}, "route", True, True),
        "kit-nonretain-filter": ("Non-retained accounting", nonretain["description"], nonretain, {}, "route", True, True),
        "kit-mock-siem-sink": ("Mock SIEM (generic HTTP)", siem["description"], siem, {}, "destination", True, False),
        "kit-archive-sink": ("Local object archive (Parquet)", archive["description"], archive, keys, "destination", True, False),
    }


def _latest(items, name):
    found = [i for i in items if i.get("name") == name]
    return max(found, key=lambda i: int(i["version"])) if found else None


def upsert_blueprint(api, name, display, summary, job, params, role, has_in, has_out):
    prior = _latest(api.get("/api/deployments/blueprints")["items"], name)
    if prior and prior.get("published"):
        nodes = (prior.get("definition") or {}).get("nodes") or [{}]
        if json.dumps(nodes[0].get("job"), sort_keys=True) == json.dumps(job, sort_keys=True):
            return f"{name}@{prior['version']}"
    version = int(prior["version"]) + 1 if prior else 1
    manifest = {"blueprint": name, "version": str(version), "display_name": display, "summary": summary,
                "labels": {"category": "demo-kit", "manifest": "cd4-public", "role": role}, "params": params}
    if has_in:
        manifest["in"] = "channel:in"
    if has_out:
        manifest["out"] = "channel:out"
    request = {"name": name, "version": version, "summary": summary, "description": summary,
               "catalog_kind": "security", "manifest": manifest,
               "definition": {"nodes": [{"id": name.replace("-", "_"), "job": job}]},
               "metadata": {"discovery": {"archetype": role, "categories": ["demo-kit"]}}}
    api.post("/api/deployments/blueprints/validate", request)
    api.post("/api/deployments/blueprints", request)
    api.post(f"/api/deployments/blueprints/{name}/{version}/publish")
    return f"{name}@{version}"


def missing_catalog_parts(api):
    published = {(i["name"], int(i["version"])) for i in api.get("/api/deployments/blueprints")["items"]
                 if i.get("published")}
    return [f"{n}@{v}" for n, v in CATALOG_PARTS.items() if (n, v) not in published]


def ensure_secret(api, name, value):
    existing = api.get("/api/secrets").get("secrets", [])
    if any(s.get("scope") == SECRET_SCOPE and s.get("name") == name for s in existing):
        return
    api.post("/api/secrets", {"scope": SECRET_SCOPE, "name": name, "value": value})


def publish_workflow(api):
    """Create (or reuse) the kit blueprints and the workflow; return 'name@version'."""
    refs = {name: upsert_blueprint(api, name, *spec) for name, spec in kit_blueprints().items()}
    c = lambda n: f"channel:kit-cd4-{n}"  # noqa: E731
    imports = [f"blueprints/{n}@{v} as {n.replace('security-siem-', '').replace('-', '_')}" for n, v in CATALOG_PARTS.items()]
    imports += [f"blueprints/{ref} as {name.replace('kit-', '').replace('-', '_')}" for name, ref in refs.items()]
    imports += ["builtins/blueprints/builtin-fanout@2 as archive_fanout",
                "builtins/blueprints/builtin-fanout@2 as reduction_fanout",
                "builtins/blueprints/builtin-log@3 as filtered_log"]
    steps = [
        {"id": "source", "uses": "panos_replay_source", "out": c("raw"),
         "params": {"fixture_glob": f"{DROP_DIR}/*.jsonl"}},
        {"id": "normalize", "uses": "panos_normalize", "in": c("raw"), "out": c("ocsf")},
        {"id": "topology", "uses": "topology_enrich", "in": c("ocsf"), "out": c("enriched")},
        {"id": "archive_fanout", "uses": "archive_fanout", "in": c("enriched"),
         "out": {"archive": c("archive"), "main": c("classify-in")}, "dispatch": {"mode": "clone"}},
        {"id": "archive", "uses": "archive_sink", "in": c("archive"),
         "params": {"archive_access_key": "${secret|kit/archive_access_key}",
                    "archive_secret_key": "${secret|kit/archive_secret_key}"}},
        {"id": "classify", "uses": "reduction_classify", "in": c("classify-in"), "out": c("classified")},
        {"id": "guard", "uses": "protected_guard", "in": c("classified"), "out": c("guarded")},
        {"id": "reduction_fanout", "uses": "reduction_fanout", "in": c("guarded"),
         "out": {"retain": c("retain-candidates"), "filter": c("nonretain-candidates")}, "dispatch": {"mode": "clone"}},
        {"id": "retain", "uses": "retain_filter", "in": c("retain-candidates"), "out": c("kept")},
        {"id": "nonretain", "uses": "nonretain_filter", "in": c("nonretain-candidates"), "out": c("filtered")},
        {"id": "siem", "uses": "mock_siem_sink", "in": c("kept")},
        {"id": "filtered_log", "uses": "filtered_log", "in": c("filtered"),
         "params": {"path": FILTERED_LOG, "create_directories": True, "truncate": False}},
    ]
    summary = ("Synthetic firewall events normalised to OCSF, reduced with a protected guard, delivered to a "
               "generic mock SIEM, with a full-fidelity local Parquet archive.")
    labels = {"category": "demo-kit", "manifest": "cd4-public"}
    prior = _latest(api.get("/api/deployments/workflows")["items"], WORKFLOW)
    if prior and prior.get("published"):
        m = prior.get("manifest") or {}
        if m.get("imports") == imports and m.get("steps") == steps:
            return f"{WORKFLOW}@{prior['version']}"
    version = int(prior["version"]) + 1 if prior else 1
    manifest = {"workflow": WORKFLOW, "version": version, "display_name": "Firewall telemetry with accountable reduction",
                "summary": summary, "labels": labels, "imports": imports, "steps": steps}
    api.post("/api/deployments/workflows", {"name": WORKFLOW, "version": version, "summary": summary,
                                            "description": summary, "manifest": manifest, "labels": labels,
                                            "status": "draft", "published": False})
    api.post(f"/api/deployments/workflows/{WORKFLOW}/{version}/publish")
    return f"{WORKFLOW}@{version}"


__all__ = ["publish_workflow", "missing_catalog_parts", "ensure_secret", "ApiError", "CATALOG_PARTS"]
