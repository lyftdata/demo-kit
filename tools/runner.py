"""./kit run: deploy a manifest, read every destination back, write the receipt."""
import json
import os
import pathlib
import re
import shutil
import sys
import time
import urllib.request
from datetime import datetime

import cd4_public
import deploy
import receipts
from kitapi import SAST, Api, now_sast

REPO = pathlib.Path("/kit/repo")
FILE_STORE = pathlib.Path("/kit/file-store")   # the Product container's /tmp
INPUT = pathlib.Path("/kit/input")
MOCK_SIEM = "http://mock-siem:8080"


def manifest(name):
    return json.loads((REPO / f"manifests/{name}.json").read_text())


def command_doc(api, scenario, extra):
    from kit import licence_info, licence_label, product_version
    edition, signed = licence_info(api)
    m = manifest(scenario)
    return {"scenario": scenario, "status": m["status"], "status_label": m["status_label"],
            "product_version": product_version(api),
            "image_digest": os.environ.get("KIT_IMAGE_DIGEST", "unknown"),
            "kit_revision": receipts.kit_revision(), "licence": licence_label(edition, signed),
            "started_sast": now_sast(), **extra}


def log(msg):
    print(f"[kit] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------- quickstart

QS_FILES = {"archive": "lyftdata/first-proof/archived.jsonl", "retain": "lyftdata/first-proof/retained.jsonl"}


def _size(rel):
    path = FILE_STORE / rel
    return path.stat().st_size if path.exists() else 0


def _rows_from(rel, offset):
    path = FILE_STORE / rel
    if not path.exists():
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read()
    return [json.loads(line) for line in data.decode().splitlines() if line.strip()]


def cmd_run_quickstart(args):
    m = manifest("quickstart-local")
    api = Api()
    run_id = "quickstart-local-" + datetime.now(SAST).strftime("%Y%m%dT%H%M%S")
    command = command_doc(api, "quickstart-local", {"run_id": run_id, "workflow": m["workflow"]["ref"]})
    deploy.ensure_group(api)
    name = "kit-quickstart-local"
    deploy.remove_named(api, name)
    offsets = {k: _size(v) for k, v in QS_FILES.items()}
    started = time.time()
    dep_id, plan, _ = deploy.create_plan_apply(api, name, m["workflow"]["ref"])
    deploy.wait_ready(api, dep_id)
    log(f"deployment {dep_id} ready; waiting for {m['datagen']['min_events']} timer events")
    jobs = deploy.job_names(plan)

    def snapshot():
        rows = {k: _rows_from(v, offsets[k]) for k, v in QS_FILES.items()}
        return rows, deploy.flow_counts(api, jobs, started)

    # The timer never stops by itself, so freeze the run: once enough rows have
    # landed, stop the deployment just after a row lands (the next tick is
    # ~30 s away), then wait for Product's per-minute counters to settle.
    deadline = time.time() + args.timeout
    seen = 0
    while time.time() < deadline:
        landed = sum(len(r) for r in snapshot()[0].values())
        if landed >= m["datagen"]["min_events"] and landed > seen and seen:
            break
        seen = max(seen, landed)
        time.sleep(1)
    deploy.stop(api, dep_id)
    log(f"deployment {dep_id} stopped after {landed} rows; waiting for counters to settle")
    previous = None
    while time.time() < deadline + 180:
        rows, counts = snapshot()
        key = json.dumps([{k: len(v) for k, v in rows.items()}, counts], sort_keys=True)
        if key == previous:
            break
        previous = key
        time.sleep(20)
    source = deploy.by_step(counts, "source")
    decision = deploy.by_step(counts, "decision")
    archive = deploy.by_step(counts, "archive")
    retain = deploy.by_step(counts, "retain")
    landed = {k: len(v) for k, v in rows.items()}
    flow = {"deployment_id": dep_id, "jobs": counts,
            "source_count": source["output_events"], "transformed_count": decision["output_events"],
            "destination_count": archive["output_events"] + retain["output_events"],
            "filtered_count": 0, "quarantined_count": 0,
            "error_count": sum(v["errors"] for v in counts.values())}
    destination = {"kind": "file-store (builtin-log)", "paths": {k: "/tmp/" + v for k, v in QS_FILES.items()},
                   "new_rows": landed, "rows": rows}
    total = sum(landed.values())
    decided = total > 0 and all(r.get("policy_stage") == "decision" and r.get("route") in ("archive", "retain")
                                for rs in rows.values() for r in rs)
    checks = [
        receipts.check(f"at least {m['datagen']['min_events']} events landed", total >= m["datagen"]["min_events"], landed),
        receipts.check("Product source output = archive rows + retain rows", source["output_events"] == total,
                       [source["output_events"], landed]),
        receipts.check("Product sink outputs = file-store rows per lane",
                       archive["output_events"] == landed["archive"] and retain["output_events"] == landed["retain"],
                       {"archive": [archive["output_events"], landed["archive"]],
                        "retain": [retain["output_events"], landed["retain"]]}),
        receipts.check("every row carries the policy decision fields", decided),
        receipts.check("no job errors", flow["error_count"] == 0, flow["error_count"]),
    ]
    generator = {"kind": "workflow timer source (quickstart-sample-telemetry-source@1)",
                 "interval": m["datagen"]["interval"], "event_count": source["output_events"],
                 "note": "Timer events are produced inside Product; eventgen is not used for this manifest."}
    ok = receipts.write(run_id, command, generator, flow, destination, checks, [
        f"Source {source['output_events']} = archive {landed['archive']} + retain {landed['retain']} "
        f"(Product sinks: archive {archive['output_events']}, retain {retain['output_events']})",
        f"Deployment {dep_id} was stopped to freeze the counts; it stays visible in the UI until the next run."])
    sys.exit(0 if ok else 1)


# ------------------------------------------------------------------ cd4

def _object_store_keys():
    lines = pathlib.Path("/kit/secrets/object-store.env").read_text().splitlines()
    env = dict(line.split("=", 1) for line in lines if "=" in line)
    return env["RUSTFS_ACCESS_KEY"], env["RUSTFS_SECRET_KEY"]


def _s3():
    from pyarrow import fs
    access, secret = _object_store_keys()
    return fs.S3FileSystem(access_key=access, secret_key=secret, endpoint_override="object-store:9000",
                           scheme="http", region=cd4_public.ARCHIVE["region"], allow_bucket_creation=True)


def retire_drops():
    drop, done = INPUT / "cd4-public", INPUT / "processed"
    drop.mkdir(parents=True, exist_ok=True)
    done.mkdir(parents=True, exist_ok=True)
    for f in drop.glob("*.jsonl"):
        shutil.move(str(f), done / f.name)


def cmd_prepare_cd4(_args):
    """Create parts, secrets and bucket; replace the deployment; print the run id on stdout."""
    api = Api()
    missing = cd4_public.missing_catalog_parts(api)
    if missing:
        raise SystemExit("[kit] cd4-public needs Catalog parts that are not imported: " + ", ".join(missing) +
                         ". They are not publicly downloadable yet (Portal R1); see manifests/cd4-public.json.")
    access, secret = _object_store_keys()
    cd4_public.ensure_secret(api, "archive_access_key", access)
    cd4_public.ensure_secret(api, "archive_secret_key", secret)
    _s3().create_dir(cd4_public.ARCHIVE["bucket"])
    ref = cd4_public.publish_workflow(api)
    deploy.ensure_group(api)
    name = "kit-cd4-public"
    deploy.remove_named(api, name)
    retire_drops()
    started = time.time()
    dep_id, plan, _ = deploy.create_plan_apply(api, name, ref)
    deploy.wait_ready(api, dep_id)
    run_id = "cd4-public-" + datetime.now(SAST).strftime("%Y%m%dT%H%M%S")
    state = {"run_id": run_id, "workflow": ref, "deployment_id": dep_id, "jobs": deploy.job_names(plan),
             "started_epoch": started, "started_sast": now_sast(),
             "connector_scope_admission": plan.get("connector_scope_admission")}
    (receipts.run_dir(run_id) / "deploy.json").write_text(json.dumps(state, indent=2) + "\n")
    log(f"{ref} deployed as deployment {dep_id}; run {run_id}")
    print(run_id)


def _ids(rows, run_id):
    pattern = re.compile(re.escape(run_id) + r"-\d{4}")
    out = []
    for row in rows:
        found = sorted(set(pattern.findall(json.dumps(row, default=str))))
        if found:
            out.append(found[0])
    return out


def _archive_rows(run_id):
    import pyarrow.parquet as pq
    from pyarrow import fs
    s3 = _s3()
    root = f"{cd4_public.ARCHIVE['bucket']}/{cd4_public.ARCHIVE['prefix']}".rstrip("/")
    rows, objects = [], 0
    for info in s3.get_file_info(fs.FileSelector(root, recursive=True, allow_not_found=True)):
        if info.type != fs.FileType.File or not info.path.endswith(".parquet"):
            continue
        objects += 1
        table = pq.read_table(info.path, filesystem=s3)
        rows.extend(r for r in table.to_pylist() if run_id in json.dumps(r, default=str))
    return rows, objects


def _siem_rows(run_id):
    with urllib.request.urlopen(MOCK_SIEM + "/readback", timeout=30) as resp:
        data = json.load(resp)
    return [r for r in data["rows"] if run_id in json.dumps(r)]


def _filtered_rows(run_id):
    path = FILE_STORE / cd4_public.FILTERED_LOG.removeprefix("/tmp/")
    if not path.exists():
        return []
    rows = (json.loads(x) for x in path.read_text().splitlines() if x.strip())
    return [r for r in rows if run_id in json.dumps(r)]


def cmd_readback_cd4(args):
    run_id = args.run_id
    path = receipts.run_dir(run_id)
    state = json.loads((path / "deploy.json").read_text())
    generator = json.loads((path / "generator.json").read_text())
    expected = set(generator["event_ids"])
    m = manifest("cd4-public")
    api = Api()
    command = command_doc(api, "cd4-public", {
        "run_id": run_id, "workflow": state["workflow"], "deployment_id": state["deployment_id"],
        "eventgen": {k: generator["eventgen_receipt"][k] for k in ("generator_kind", "scenario", "seed", "event_count")}})
    command["started_sast"] = state["started_sast"]
    deadline = time.time() + args.timeout
    previous, snap = None, None
    while time.time() < deadline:
        archive, objects = _archive_rows(run_id)
        siem, filtered = _siem_rows(run_id), _filtered_rows(run_id)
        counts = deploy.flow_counts(api, state["jobs"], state["started_epoch"])
        key = (len(archive), len(siem), len(filtered), json.dumps(counts, sort_keys=True))
        snap = (archive, objects, siem, filtered, counts)
        # Product flushes per-job counters after the rows land. On v3.0.0-eap.5 this
        # lag was observed at 4-8 minutes, so the default wait is 720 s; the loop
        # still exits as soon as destinations and counters agree and are stable.
        landed = len(archive) >= len(expected) and len(siem) + len(filtered) >= len(expected)
        counted = (deploy.by_step(counts, "source")["output_events"] >= len(expected)
                   and deploy.by_step(counts, "archive")["output_events"] >= len(archive)
                   and deploy.by_step(counts, "siem")["output_events"] >= len(siem)
                   and deploy.by_step(counts, "filtered_log")["output_events"] >= len(filtered))
        if landed and counted and key == previous:
            break
        previous = key
        time.sleep(10)
    archive, objects, siem, filtered, counts = snap
    sets = {"archive": set(_ids(archive, run_id)), "siem": set(_ids(siem, run_id)),
            "filtered": set(_ids(filtered, run_id))}
    step = {s: deploy.by_step(counts, s) for s in ("source", "normalize", "classify", "retain", "nonretain",
                                                   "siem", "archive", "filtered_log")}
    generated = generator["event_count"]
    counts_seen = {"requested": generator.get("requested_count"), "eventgen_reported": generator.get("reported_count"),
                   "eventgen_receipt": generator["eventgen_receipt"].get("event_count"),
                   "parsed": generator.get("parsed_count"), "event_ids": len(generator["event_ids"]),
                   "unique_event_ids": len(expected), "generated": generated}
    retained, filtered_n = len(siem), len(filtered)
    protected = sum(1 for r in siem if r.get("class_uid") == 2004)
    flow = {"deployment_id": state["deployment_id"], "jobs": counts,
            "source_count": step["source"]["output_events"], "accepted_count": step["normalize"]["output_events"],
            "transformed_count": step["classify"]["output_events"],
            "destination_count": {"mock_siem": step["siem"]["output_events"],
                                  "archive": step["archive"]["output_events"],
                                  "filtered_log": step["filtered_log"]["output_events"]},
            "retained_count": step["retain"]["output_events"], "filtered_count": step["nonretain"]["output_events"],
            "quarantined_count": 0, "error_count": sum(v["errors"] for v in counts.values())}
    destination = {
        "mock_siem": {"rows": retained, "unique_ids": len(sets["siem"]), "protected_class_2004": protected},
        "object_archive": {"rows": len(archive), "unique_ids": len(sets["archive"]), "parquet_objects_scanned": objects,
                           "bucket": cd4_public.ARCHIVE["bucket"], "prefix": cd4_public.ARCHIVE["prefix"]},
        "filtered_accounting": {"rows": filtered_n, "unique_ids": len(sets["filtered"]), "path": cd4_public.FILTERED_LOG},
        "run_ids": [run_id],
    }
    union = sets["siem"] | sets["filtered"]
    checks = [
        receipts.check("eventgen requested = reported = parsed = unique event ids",
                       len(set(counts_seen.values())) == 1, counts_seen),
        receipts.check(f"generated meets the manifest minimum ({m['datagen']['min_events']})",
                       generated >= m["datagen"]["min_events"], [generated, m["datagen"]["min_events"]]),
        receipts.check("generated = retained + filtered", generated == retained + filtered_n,
                       [generated, retained, filtered_n]),
        receipts.check("archive rows = generated", len(archive) == generated, [len(archive), generated]),
        receipts.check("archive id set = generated id set", sets["archive"] == expected,
                       {"missing": len(expected - sets["archive"]), "foreign": len(sets["archive"] - expected)}),
        receipts.check("mock SIEM rows = retained, no duplicate ids", retained == len(sets["siem"]),
                       [retained, len(sets["siem"])]),
        receipts.check("filtered rows have no duplicate ids", filtered_n == len(sets["filtered"]),
                       [filtered_n, len(sets["filtered"])]),
        receipts.check("retained and filtered ids are disjoint", not (sets["siem"] & sets["filtered"]),
                       len(sets["siem"] & sets["filtered"])),
        receipts.check("retained + filtered id set = generated id set", union == expected,
                       {"missing": len(expected - union), "foreign": len(union - expected)}),
        receipts.check("Product source output = generated", step["source"]["output_events"] == generated,
                       [step["source"]["output_events"], generated]),
        receipts.check("Product sink outputs match the readbacks",
                       step["siem"]["output_events"] == retained and step["archive"]["output_events"] == len(archive)
                       and step["filtered_log"]["output_events"] == filtered_n, flow["destination_count"]),
        receipts.check("no job errors", flow["error_count"] == 0, flow["error_count"]),
    ]
    pause = {"pause_to_alert": {"status": "not_implemented", "phase": "P2",
                                "reason": "needs Product eventgen --pause, which is post-3.0.0"}}
    ok = receipts.write(run_id, command, generator, flow, destination, checks, [
        f"{generated} generated = {retained} retained + {filtered_n} filtered; archive {len(archive)}; "
        f"mock SIEM {retained} ({protected} protected class 2004)",
        "Pause-to-alert: not_implemented (phase P2); this receipt does not prove it."], extra=pause)
    sys.exit(0 if ok else 1)


def add_run_commands(sub):
    p = sub.add_parser("run")
    p.add_argument("manifest", choices=["quickstart-local"])
    p.add_argument("--timeout", type=int, default=240)
    p.set_defaults(fn=cmd_run_quickstart)
    p = sub.add_parser("prepare")
    p.add_argument("manifest", choices=["cd4-public"])
    p.add_argument("--count", type=int)
    p.add_argument("--seed", type=int)
    p.set_defaults(fn=cmd_prepare_cd4)
    p = sub.add_parser("readback")
    p.add_argument("manifest", choices=["cd4-public"])
    p.add_argument("--run-id", required=True)
    p.add_argument("--timeout", type=int, default=720)
    p.set_defaults(fn=cmd_readback_cd4)
