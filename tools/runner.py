"""./kit run: deploy a manifest, read every destination back, write the receipt."""
import hashlib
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
import panos_synth
import receipts
from kitapi import SAST, Api, now_sast

REPO = pathlib.Path("/kit/repo")
FILE_STORE = pathlib.Path("/kit/file-store")   # the Product container's /tmp
INPUT = pathlib.Path("/kit/input")
MOCK_SIEM = "http://mock-siem:8080"
MOCK_WEBHOOK = "http://mock-webhook:8080"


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
                 "note": "Timer events are produced inside Product by the Catalog source."}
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
                         ". They are not in this repository yet (a licence decision is pending); see manifests/cd4-public.json.")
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
             "started_epoch": started, "started_sast": now_sast(), "webhook_offset": len(_webhook_rows()),
             "connector_scope_admission": plan.get("connector_scope_admission")}
    (receipts.run_dir(run_id) / "deploy.json").write_text(json.dumps(state, indent=2) + "\n")
    log(f"{ref} deployed as deployment {dep_id}; run {run_id}")
    print(run_id)


def _webhook_rows():
    with urllib.request.urlopen(MOCK_WEBHOOK + "/readback", timeout=30) as resp:
        return json.load(resp)["rows"]


def _silence_alerts(offset):
    return [r for r in _webhook_rows()[offset:] if r.get("kit_demo") == "cd4-public"
            and (r.get("alert") or {}).get("kind") == "silent-feed"]


def _publish(run_id, batch_no, rows):
    """Atomically publish one batch file; the source glob only matches *.jsonl."""
    drop = INPUT / "cd4-public"
    part = drop / f".{run_id}-{batch_no:03d}.jsonl.part"
    part.write_bytes(panos_synth.encode(e for _, _, e in rows))
    os.chmod(part, 0o644)
    part.rename(drop / f"{run_id}-{batch_no:03d}.jsonl")


def cmd_feed_cd4(args):
    """Generate the synthetic corpus and publish it; with the silence beat, pause one feed until its alert."""
    m = manifest("cd4-public")
    spec = m["datagen"]
    count = spec["count"] if args.count is None else args.count
    seed = spec["seed"] if args.seed is None else args.seed
    if count < spec["min_events"]:
        raise SystemExit(f"[kit] --count {count} is below the manifest minimum of {spec['min_events']}.")
    path = receipts.run_dir(args.run_id)
    state = json.loads((path / "deploy.json").read_text())
    rows = panos_synth.corpus(count, seed)
    before = panos_synth.summary(rows)
    ids = []
    for index, (_, _, event) in enumerate(rows):
        event["event"]["generator_id"] = event["event"]["id"]
        event["event"]["id"] = f"{args.run_id}-{index:04d}"
        ids.append(event["event"]["id"])
    published = panos_synth.encode(e for _, _, e in rows)
    phase1, live_rest, paused_rest = panos_synth.plan(rows)
    paused_feed, live_feed = paused_rest[0][0], live_rest[0][0]
    batch = [0]

    def publish(chunk):
        batch[0] += 1
        _publish(args.run_id, batch[0], chunk)

    schedule = {"silence_after": cd4_public.SILENCE_AFTER, "paused_feed": paused_feed, "live_feed": live_feed}
    log(f"publishing {len(phase1)} events from both feeds ({', '.join(panos_synth.FEEDS)})")
    for i in range(0, len(phase1), 20):
        publish(phase1[i:i + 20])
        time.sleep(0.5)
    schedule["paused_at_sast"], paused_epoch = now_sast(), time.time()
    log(f"pausing feed {paused_feed}; {live_feed} keeps sending one event a second")
    alert, alert_epoch, live_left = None, None, list(live_rest)
    deadline = time.time() + args.alert_timeout
    while time.time() < deadline:
        if live_left:
            publish([live_left.pop(0)])
        found = [a for a in _silence_alerts(state["webhook_offset"]) if a["alert"].get("source") == paused_feed]
        if found and alert is None:
            alert, alert_epoch = found[0], time.time()
            schedule["alert_observed_at_sast"] = now_sast()
            log(f"silence alert for {paused_feed} at the mock webhook after {alert_epoch - paused_epoch:.1f}s")
        if alert is not None and not live_left:
            break
        time.sleep(1)
    if live_left:
        publish(live_left)
    schedule["live_feed_finished_sast"] = now_sast()
    early = [a for a in _silence_alerts(state["webhook_offset"]) if a["alert"].get("source") == live_feed]
    schedule["resumed_at_sast"] = now_sast()
    log(f"resuming feed {paused_feed}: {len(paused_rest)} events")
    for i in range(0, len(paused_rest), 20):
        publish(paused_rest[i:i + 20])
        time.sleep(0.5)
    pause = {"status": "proven" if alert is not None and not early else "failed",
             "paused_feed": paused_feed, "live_feed": live_feed, **schedule,
             "pause_to_alert_seconds": round(alert_epoch - paused_epoch, 1) if alert else None,
             "observation": "the kit polls the mock webhook readback once a second, so +/- 1 s",
             "alert": alert, "live_feed_alerts_before_resume": early}
    generator = {
        "tool": "kit panos_synth (synthetic PAN-OS JSON, tools/panos_synth.py, Apache-2.0)",
        "synthetic": True, "seed": seed, "requested_count": count, "event_count": len(rows),
        "corpus_sha256": before["corpus_sha256"], "summary": before,
        "published": {"batches": batch[0], "sha256": hashlib.sha256(published).hexdigest(),
                      "bytes": len(published),
                      "modification": "event.id set to <run_id>-<index>; the generator's id kept as event.generator_id"},
        "event_ids": ids, "pause_to_alert": pause,
    }
    (path / "generator.json").write_text(json.dumps(generator, indent=2) + "\n")
    log(f"published {len(rows)} synthetic events in {batch[0]} batches (seed {seed}, corpus sha256 "
        f"{before['corpus_sha256'][:12]}); pause-to-alert: {pause['status']}")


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
        "generator": {k: generator[k] for k in ("tool", "seed", "event_count", "corpus_sha256")}})
    command["started_sast"] = state["started_sast"]
    deadline = time.time() + args.timeout
    previous, snap = None, None
    while time.time() < deadline:
        archive, objects = _archive_rows(run_id)
        siem, filtered = _siem_rows(run_id), _filtered_rows(run_id)
        counts = deploy.flow_counts(api, state["jobs"], state["started_epoch"])
        key = (len(archive), len(siem), len(filtered), json.dumps(counts, sort_keys=True))
        snap = (archive, objects, siem, filtered, counts)
        # Product flushes per-job counters some time after the rows land, and the lag
        # can reach several minutes on a busy server, so the default wait is 720 s; the
        # loop still exits as soon as destinations and counters agree and are stable.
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
    counts_seen = {"requested": generator.get("requested_count"), "generated": generated,
                   "event_ids": len(generator["event_ids"]), "unique_event_ids": len(expected)}
    expected_retained = generator["summary"]["expected_retained"]
    pause = generator["pause_to_alert"]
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
        receipts.check("requested = generated = unique event ids", len(set(counts_seen.values())) == 1, counts_seen),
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
        receipts.check("mock SIEM rows = the generator's expected retained count (reduction classifier + guard)",
                       retained == expected_retained, [retained, expected_retained]),
        receipts.check("every mock SIEM row is OCSF 1.8.0 and keeps the original record in unmapped.source",
                       bool(siem) and all((r.get("metadata") or {}).get("version") == "1.8.0"
                                          and (r.get("unmapped") or {}).get("source") for r in siem), None),
        receipts.check("every routed event carries a reduction reason code",
                       all((r.get("reduction") or {}).get("reason_code") for r in siem + filtered), None),
        receipts.check("no job errors", flow["error_count"] == 0, flow["error_count"]),
        receipts.check(f"pause-to-alert: the paused feed ({pause['paused_feed']}) alerted at the mock webhook, "
                       f"and the live feed did not", pause["status"] == "proven",
                       {"pause_to_alert_seconds": pause["pause_to_alert_seconds"],
                        "live_feed_alerts_before_resume": len(pause["live_feed_alerts_before_resume"])}),
    ]
    reasons = {}
    for r in siem + filtered:
        code = (r.get("reduction") or {}).get("reason_code", "none")
        reasons[code] = reasons.get(code, 0) + 1
    destination["reason_codes"] = dict(sorted(reasons.items()))
    destination["mock_webhook"] = {"silence_alert": pause["alert"]}
    seconds = pause["pause_to_alert_seconds"]
    ok = receipts.write(run_id, command, {k: v for k, v in generator.items() if k != "event_ids"}, flow,
                        destination, checks, [
        f"{generated} generated = {retained} retained + {filtered_n} filtered; archive {len(archive)}; "
        f"mock SIEM {retained} ({protected} protected class 2004)",
        f"Reason codes: {', '.join(f'{k} {v}' for k, v in destination['reason_codes'].items())}",
        f"Pause-to-alert: {pause['status']}: feed {pause['paused_feed']} paused {pause['paused_at_sast']}, "
        f"silence alert at the mock webhook after {seconds} s (monitor threshold {pause['silence_after']})"],
        extra={"pause_to_alert": pause})
    sys.exit(0 if ok else 1)


def add_run_commands(sub):
    p = sub.add_parser("run")
    p.add_argument("manifest", choices=["quickstart-local"])
    p.add_argument("--timeout", type=int, default=240)
    p.set_defaults(fn=cmd_run_quickstart)
    p = sub.add_parser("prepare")
    p.add_argument("manifest", choices=["cd4-public"])
    p.set_defaults(fn=cmd_prepare_cd4)
    p = sub.add_parser("feed")
    p.add_argument("manifest", choices=["cd4-public"])
    p.add_argument("--run-id", required=True)
    p.add_argument("--count", type=int)
    p.add_argument("--seed", type=int)
    p.add_argument("--alert-timeout", type=int, default=120)
    p.set_defaults(fn=cmd_feed_cd4)
    p = sub.add_parser("readback")
    p.add_argument("manifest", choices=["cd4-public"])
    p.add_argument("--run-id", required=True)
    p.add_argument("--timeout", type=int, default=720)
    p.set_defaults(fn=cmd_readback_cd4)
