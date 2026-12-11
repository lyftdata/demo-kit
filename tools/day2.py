"""day2-gitops-quarantine: Workflows as code (GitOps), then a quarantine lane for drifted records (R2, day-2 ops).

The Workflow kit-contract-check-quarantine is not published by the kit: it lives in gitops/ as a spec, and the real
`lyftdata git-ops` CLI validates, plans and applies it (./kit gitops validate | plan | apply). The kit publishes only
the two blueprints the spec imports:
  kit-day2-file-feed@1  streams JSON records from the kit's file drop /kit/input/day2/
  kit-contract-gate@1   native DSL: every record is stamped route=valid, contract=service-event-v1; a record without a
                        numeric latency_ms is stamped route=quarantine with a quarantine_reason
The Workflow routes valid records to /tmp/kit/day2/accepted.jsonl and the rest to /tmp/kit/day2/quarantine.jsonl.

./kit run day2-gitops-quarantine runs validate -> plan -> apply -> plan through the CLI, deploys the applied Workflow,
drops one valid and one drifted record (fixtures/day2/records.jsonl) and reads both lanes back into a receipt.
"""
import json
import pathlib
import sys
from datetime import datetime

import cd4_public
import deploy
import receipts
from kitapi import SAST, Api, wait_for

WORKFLOW = "kit-contract-check-quarantine"
REF = f"{WORKFLOW}@1"
DEPLOYMENT = "kit-day2-quarantine"
DROP_DIR = "/kit/input/day2"
LANES = {"accepted": "kit/day2/accepted.jsonl", "quarantine": "kit/day2/quarantine.jsonl"}   # under the file store
INPUT = pathlib.Path("/kit/input")
FILE_STORE = pathlib.Path("/kit/file-store")
FIXTURE = pathlib.Path("/kit/repo/fixtures/day2/records.jsonl")
SPEC = pathlib.Path("/kit/repo/gitops/workflows/contract-check-quarantine.workflow.yaml")   # JSON, valid YAML
CH_IN = {"worker-channel": {"worker-channel-name": "in"}}
CH_OUT = {"worker-channel": {"worker-channel-name": "out"}}
REASON = "contract service-event-v1: latency_ms is missing or not a number"
CLI_BUG = "3.0.2 CLI edition-check bug; fixed in 3.0.3"


def blueprints():
    """name -> (display, job, role, has_in, has_out)."""
    feed = {
        "name": "kit-day2-file-feed",
        "description": "Streams JSON records from the kit's day-2 file drop (keeps watching for new files).",
        "input": {"files": {"path": DROP_DIR + "/*.jsonl", "payload-mode": "json", "start-at-beginning": True,
                            "glob-minimum-cooldown": 250}},
        "actions": [],
        "output": CH_OUT,
    }
    gate = {
        "name": "kit-contract-gate",
        "description": "Checks the service-event contract with native DSL and stamps route=valid or route=quarantine.",
        "input": CH_IN,
        "actions": [
            {"add": {"description": "Default: the record meets the contract.",
                     "output-fields": {"route": "valid", "contract": "service-event-v1"}, "overwrite": True}},
            {"add": {"description": "Quarantine records whose latency_ms is missing or not a number (format drift).",
                     "condition": "type(latency_ms) ~= 'number'",
                     "output-fields": {"route": "quarantine", "quarantine_reason": REASON}, "overwrite": True}},
        ],
        "output": CH_OUT,
    }
    return {"kit-day2-file-feed": ("Day-2 file feed", feed, "source", False, True),
            "kit-contract-gate": ("Contract gate (native DSL)", gate, "validator", True, True)}


def publish_blueprints(api):
    refs = {}
    for name, (display, job, role, has_in, has_out) in blueprints().items():
        refs[name] = cd4_public.upsert_blueprint(api, name, display, job["description"], job, {}, role, has_in,
                                                 has_out, manifest_id="day2-gitops-quarantine", catalog_kind="integration")
    wrong = {n: r for n, r in refs.items() if not r.endswith("@1")}
    if wrong:
        raise SystemExit(f"[kit] gitops/ pins the day-2 blueprints at @1, but this server has {wrong}. "
                         "Update gitops/workflows/contract-check-quarantine.workflow.yaml to match.")
    return refs


def missing_catalog_parts(_api):
    return []   # kit-owned parts only


def load_spec(path=SPEC):
    return json.loads(pathlib.Path(path).read_text())


def workflow_published(api):
    return any(w.get("name") == WORKFLOW and int(w.get("version") or 0) == 1 and w.get("published")
               for w in api.get("/api/deployments/workflows")["items"])


def publish_workflow(api):
    """Ensure kit-contract-check-quarantine@1: blueprints first, then the gitops/ spec through the Workflows API when
    GitOps has not applied it (./kit gate and licences without GitOps). Returns the ref."""
    publish_blueprints(api)
    if workflow_published(api):
        return REF
    spec = load_spec()
    m = spec["manifest"]
    api.post("/api/deployments/workflows", {"name": spec["name"], "version": spec["version"], "summary": spec["summary"],
                                            "description": spec["summary"], "manifest": m, "labels": m.get("labels", {}),
                                            "status": "draft", "published": False})
    api.post(f"/api/deployments/workflows/{spec['name']}/{spec['version']}/publish")
    return REF


def cmd_prepare(_args):
    (INPUT / "day2").mkdir(parents=True, exist_ok=True)
    print(json.dumps(publish_blueprints(Api())))


def cmd_publish(_args):
    api = Api()
    already = workflow_published(api)
    print(json.dumps({"workflow": publish_workflow(api), "via": "existing" if already else "workflows-api"}))


# ------------------------------------------------------------------ runner

def parse_gitops(text):
    """The CLI's --json outputs, each preceded by a '### <verb>' line (see ./kit). Returns [(verb, doc)]."""
    out, verb, buf = [], None, []
    for line in text.splitlines() + ["### end"]:
        if line.startswith("### "):
            if verb is not None:
                raw = "\n".join(buf).strip()
                start = raw.find("{")
                try:
                    out.append((verb, json.loads(raw[start:]) if start >= 0 else {"raw": raw}))
                except ValueError:
                    out.append((verb, {"raw": raw}))
            verb, buf = line[4:].strip(), []
        else:
            buf.append(line)
    return out


def summary_counts(doc):
    """valid / planned / applied / noop style counters from one CLI result, wherever the CLI puts them."""
    found = {}

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(v, (int, bool)) and k in ("valid", "invalid", "planned", "create", "created", "update",
                                                         "updated", "delete", "deleted", "applied", "noop", "no_op",
                                                         "unchanged", "errors", "warnings"):
                    found.setdefault(k, v)
                else:
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(doc)
    return found


def fixture(stamp, path=FIXTURE):
    rows = []
    for line in pathlib.Path(path).read_text().splitlines():
        if line.strip():
            rows.append(json.loads(line.replace("{run}", stamp)))
    return rows


def lane_rows(name, offset):
    path = FILE_STORE / LANES[name]
    if not path.exists():
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read()
    return [json.loads(x) for x in data.decode().splitlines() if x.strip()]


def lane_size(name):
    path = FILE_STORE / LANES[name]
    return path.stat().st_size if path.exists() else 0


def evaluate(gitops, rows, accepted, quarantine, stamp):
    steps = [(verb, summary_counts(doc)) for verb, doc in gitops]
    by_verb = {}
    for verb, counts in steps:
        by_verb.setdefault(verb, []).append(counts)
    ids = lambda rs: [r.get("record_id") for r in rs if str(r.get("record_id", "")).startswith(f"day2-{stamp}-")]  # noqa: E731
    want = {r["record_id"]: r["expect_lane"] for r in rows}
    acc, qua = ids(accepted), ids(quarantine)
    plans = by_verb.get("plan", [])
    last_plan = plans[-1] if plans else {}
    checks = [] if not gitops else [
        receipts.check("git-ops validate: valid, no errors", bool(by_verb.get("validate"))
                       and not by_verb["validate"][0].get("errors") and not by_verb["validate"][0].get("invalid"),
                       by_verb.get("validate")),
        receipts.check("git-ops plan -> apply -> plan again: the second plan is a no-op",
                       len(plans) >= 2 and bool(last_plan.get("noop") or last_plan.get("no_op") or last_plan.get("unchanged"))
                       and not any(last_plan.get(k) for k in ("create", "created", "update", "updated", "delete",
                                                               "deleted", "planned")),
                       {"plans": plans, "apply": by_verb.get("apply")}),
    ]
    checks += [
        receipts.check("accepted rows = the valid record, exact id set",
                       set(acc) == {i for i, lane in want.items() if lane == "accepted"} and len(acc) == len(set(acc)),
                       acc),
        receipts.check("quarantine rows = the drifted record, exact id set",
                       set(qua) == {i for i, lane in want.items() if lane == "quarantine"} and len(qua) == len(set(qua)),
                       qua),
        receipts.check("no record in both lanes", not set(acc) & set(qua), sorted(set(acc) & set(qua))),
        receipts.check("every quarantined row carries the contract-check reason",
                       bool(quarantine) and all(r.get("quarantine_reason") == REASON for r in quarantine
                                                if r.get("record_id") in qua), REASON),
    ]
    return checks, steps


def cmd_run(args):
    from runner import command_doc
    api = Api()
    stamp = datetime.now(SAST).strftime("%Y%m%dT%H%M%S")
    run_id = f"day2-gitops-quarantine-{stamp}"
    gitops = parse_gitops(sys.stdin.read()) if args.gitops_stdin else []
    command = command_doc(api, "day2-gitops-quarantine", {"run_id": run_id, "workflow": REF, "deployment": DEPLOYMENT,
                                                          "gitops_manifest": "gitops/lyftdata-gitops.yaml"})
    if not workflow_published(api):
        raise SystemExit(f"[kit] {REF} is not on the server yet: ./kit gitops apply")
    for verb, doc in gitops:
        print(f"[kit] git-ops {verb}: {json.dumps(summary_counts(doc), separators=(',', ':'))}", flush=True)
    deploy.ensure_group(api)
    deploy.remove_named(api, DEPLOYMENT)
    # The files input fails permanently if its directory is missing when it starts: create the drop first.
    (INPUT / "day2").mkdir(parents=True, exist_ok=True)
    dep_id, plan, _report = deploy.create_plan_apply(api, DEPLOYMENT, REF)
    deploy.wait_ready(api, dep_id)
    admission = plan.get("connector_scope_admission") or {}
    origin = "applied by GitOps" if gitops else "published through the Workflows API"
    print(f"[kit] {REF} ({origin}) deployed as {DEPLOYMENT} (id {dep_id}): "
          f"{len(deploy.job_names(plan))} jobs, listener ready", flush=True)

    rows = fixture(stamp)
    offsets = {k: lane_size(k) for k in LANES}
    drop = INPUT / "day2"
    drop.mkdir(parents=True, exist_ok=True)
    tmp = drop / f".{run_id}.tmp"
    tmp.write_text("".join(json.dumps({k: v for k, v in r.items() if k != "expect_lane"}) + "\n" for r in rows))
    tmp.rename(drop / f"{run_id}.jsonl")
    print(f"[kit] dropped {len(rows)} records: " + ", ".join(f"{r['record_id']} ({r['expect_lane']})" for r in rows),
          flush=True)

    def landed():
        a, q = lane_rows("accepted", offsets["accepted"]), lane_rows("quarantine", offsets["quarantine"])
        return (a, q) if len(a) + len(q) >= len(rows) else None
    try:
        accepted, quarantine = wait_for(landed, args.timeout, interval=2, what="both records in their lanes")
    except SystemExit:
        accepted, quarantine = lane_rows("accepted", offsets["accepted"]), lane_rows("quarantine", offsets["quarantine"])
    checks, steps = evaluate(gitops, rows, accepted, quarantine, stamp)
    destination = {"accepted": {"path": "/tmp/" + LANES["accepted"], "rows": accepted},
                   "quarantine": {"path": "/tmp/" + LANES["quarantine"], "rows": quarantine}}
    flow = {"deployment_id": dep_id, "workflow": REF, "jobs": deploy.job_names(plan), "gitops": steps,
            "connector_scope_admission": {k: admission.get(k) for k in ("kind", "status", "projected",
                                                                         "source_limit", "destination_limit")}}
    generator = {"kind": "kit-fixture", "fixture": "fixtures/day2/records.jsonl", "records": len(rows)}
    gitops_line = ("GitOps: " + " -> ".join(f"{v} {json.dumps(c, separators=(',', ':'))}" for v, c in steps)
                   if steps else f"GitOps beat: not run ({CLI_BUG}: the CLI refused GitOps although the Server includes "
                   "plain GitOps in Community+ and above); the same gitops/ spec was published through the Workflows API")
    flow["gitops_status"] = "ran" if steps else f"not run: {CLI_BUG}"
    lines = [gitops_line,
             f"Accepted ({destination['accepted']['path']}): " + ", ".join(r.get("record_id", "?") for r in accepted),
             f"Quarantine ({destination['quarantine']['path']}): " + ", ".join(
                 f"{r.get('record_id', '?')} [{r.get('quarantine_reason')}]" for r in quarantine)]
    ok = receipts.write(run_id, command, generator, flow, destination, checks, lines)
    raise SystemExit(0 if ok else 1)


def add_day2_commands(sub):
    sub.add_parser("prepare-day2").set_defaults(fn=cmd_prepare)
    sub.add_parser("publish-day2").set_defaults(fn=cmd_publish)
    p = sub.add_parser("run-day2")
    p.add_argument("--gitops-stdin", action="store_true")
    p.add_argument("--timeout", type=int, default=120)
    p.set_defaults(fn=cmd_run)

