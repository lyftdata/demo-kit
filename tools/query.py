"""./kit query: read the cd4-public Parquet archive in place, from the kit's local object store, with pyarrow.

    ./kit query objects [--run-id ID]      the archive's day/hour partitions, objects per partition, this run's rows
    ./kit query count   [--run-id ID]      archived rows for a run, distinct event ids, and the generated count
    ./kit query classes [--run-id ID]      archived rows for a run grouped by OCSF class
    ./kit query raw     [--run-id ID] [EVENT_ID]
                                           one archived event's original record (unmapped.source), checked against
                                           the line the feed wrote; default: the run's first class 2004 threat

The run defaults to the latest cd4-public run. Every run archives under the same synthetic dates, so a run's rows are
selected by its event ids. Each query prints the equivalent DuckDB SQL for readers who prefer SQL.
"""
import json
import re

import cd4_public
import receipts

# In wall-clock mode the stalled checker ticks every `timeout`, so a silence alert fires within [timeout, 2 x timeout)
# of the feed going quiet (Product Owner, 11 Dec 2026). The check is "measured < 2 x threshold" and records the
# measured value. Narration: "within the threshold plus the check interval", never tighter.
PAUSE_BOUND_FACTOR = 2

ROOT = f"{cd4_public.ARCHIVE['bucket']}/{cd4_public.ARCHIVE['prefix']}".rstrip("/")
S3_URL = f"s3://{ROOT}/**/*.parquet"
PARTITION = re.compile(r"/dt=(\d{4}-\d{2}-\d{2})/hour=(\d{2})/")


def latest_run(prefix="cd4-public-"):
    if not receipts.RUN.exists():
        return None
    # v2 run ids are UTC with a Z suffix; older ones were local +02:00 without it. Newer format first, so a v2 run
    # always counts as later than any v1 run on a volume that holds both.
    runs = sorted((p.name for p in receipts.RUN.iterdir()
                   if p.is_dir() and p.name.startswith(prefix) and (p / "generator.json").exists()),
                  key=lambda name: (name.endswith("Z"), name))
    return runs[-1] if runs else None


def objects():
    from pyarrow import fs
    from runner import _s3
    s3 = _s3()
    infos = s3.get_file_info(fs.FileSelector(ROOT, recursive=True, allow_not_found=True))
    return s3, [i for i in infos if i.type == fs.FileType.File and i.path.endswith(".parquet")]


def event_id(row):
    return ((row.get("metadata") or {}).get("uid")) or ""


def run_rows(run_id):
    """(path, row) for every archived row of the run."""
    import pyarrow.parquet as pq
    s3, files = objects()
    out = []
    for info in files:
        for row in pq.read_table(info.path, filesystem=s3).to_pylist():
            if event_id(row).startswith(run_id + "-"):
                out.append((info.path, row))
    return files, out


def feed_records(run_id):
    """event id -> the record exactly as the synthetic feed published it for this run.

    Read from the input drop while the run's files are still there; otherwise rebuilt from the run's seed and count
    (the corpus is deterministic and the feed stamps the run's ids the same way, see runner.cmd_feed_cd4)."""
    out = {}
    for path in sorted(cd4_public_input().glob(f"{run_id}-*.jsonl")):
        for line in path.read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                out[(rec.get("event") or {}).get("id")] = rec
    if out:
        return out
    import panos_synth
    gen = json.loads((receipts.RUN / run_id / "generator.json").read_text())
    for index, (_, _, event) in enumerate(panos_synth.corpus(gen["event_count"], gen["seed"])):
        event["event"]["generator_id"] = event["event"]["id"]
        event["event"]["id"] = f"{run_id}-{index:04d}"
        out[event["event"]["id"]] = event
    return out


def strip_nulls(value):
    """Parquet structs carry every field of the merged schema; drop the absent (null) ones before comparing."""
    if isinstance(value, dict):
        return {k: strip_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [strip_nulls(v) for v in value]
    return value


def cd4_public_input():
    import pathlib
    return pathlib.Path(cd4_public.DROP_DIR)


def sql(text):
    print(f"\n-- SQL equivalent (DuckDB): {text}")


def resolve(args):
    run_id = args.run_id or latest_run()
    if not run_id:
        raise SystemExit("No cd4-public run yet: ./kit run cd4-public")
    return run_id


def cmd_query(args):
    run_id = resolve(args)
    where = f"metadata.uid LIKE '{run_id}-%'"
    if args.what == "objects":
        files, rows = run_rows(run_id)
        parts = {}
        for info in files:
            m = PARTITION.search(info.path)
            key = f"dt={m.group(1)}/hour={m.group(2)}" if m else "(no partition)"
            parts.setdefault(key, [0, 0])[0] += 1
        for path, _ in rows:
            m = PARTITION.search(path)
            parts.setdefault(f"dt={m.group(1)}/hour={m.group(2)}" if m else "(no partition)", [0, 0])[1] += 1
        print(f"archive s3://{ROOT}/ (local object store): {len(files)} Parquet objects")
        print(f"{'partition':<28} {'objects':>8} {'rows of ' + run_id:>48}")
        for key in sorted(parts):
            print(f"{key:<28} {parts[key][0]:>8} {parts[key][1]:>48}")
        sql(f"SELECT dt, hour, count(*) FROM read_parquet('{S3_URL}', hive_partitioning = true) WHERE {where} GROUP BY ALL")
    elif args.what == "count":
        _, rows = run_rows(run_id)
        ids = {event_id(r) for _, r in rows}
        expected = set(feed_records(run_id))
        print(f"run {run_id}")
        print(f"  generated (feed)    {len(expected)}")
        print(f"  archived rows       {len(rows)}")
        print(f"  distinct event ids  {len(ids)}")
        print(f"  id sets equal       {ids == expected}")
        if len(rows) > len(ids):
            print(f"  note: {len(rows) - len(ids)} rows repeat an event id (the run's records were archived more than once)")
        sql(f"SELECT count(*), count(DISTINCT metadata.uid) FROM read_parquet('{S3_URL}') WHERE {where}")
    elif args.what == "classes":
        _, rows = run_rows(run_id)
        groups = {}
        for _, r in rows:
            key = (r.get("class_uid"), r.get("class_name"))
            groups[key] = groups.get(key, 0) + 1
        print(f"run {run_id}: archived rows by OCSF class")
        for (uid, name), n in sorted(groups.items(), key=lambda kv: -kv[1]):
            print(f"  {uid:>6}  {name:<28} {n:>5}")
        print(f"  {'':>6}  {'total':<28} {sum(groups.values()):>5}")
        sql(f"SELECT class_uid, class_name, count(*) FROM read_parquet('{S3_URL}') WHERE {where} GROUP BY ALL ORDER BY 3 DESC")
    elif args.what == "raw":
        _, rows = run_rows(run_id)
        pick = None
        for path, r in sorted(rows, key=lambda pr: event_id(pr[1])):
            if (args.event_id and event_id(r) == args.event_id) or (not args.event_id and r.get("class_uid") == 2004):
                pick = (path, r)
                break
        if not pick:
            raise SystemExit(f"No archived event {'%s' % args.event_id if args.event_id else 'of class 2004'} for {run_id}")
        path, r = pick
        original = strip_nulls((r.get("unmapped") or {}).get("source"))
        fed = feed_records(run_id).get(event_id(r))
        print(f"{event_id(r)}  class {r.get('class_uid')} {r.get('class_name')}  OCSF {(r.get('metadata') or {}).get('version')}")
        print(f"object {path}")
        print("unmapped.source (the original record):")
        print(json.dumps(original, indent=2, sort_keys=True))
        print(f"matches the line the feed wrote: {original == fed}")
        sql(f"SELECT unmapped.source FROM read_parquet('{S3_URL}') WHERE metadata.uid = '{event_id(r)}'")


def add_query_command(sub):
    p = sub.add_parser("query", help="read the cd4-public Parquet archive in place")
    p.add_argument("what", choices=["objects", "count", "classes", "raw"])
    p.add_argument("event_id", nargs="?")
    p.add_argument("--run-id")
    p.set_defaults(fn=cmd_query)


# ------------------------------------------------------------ scenario: cd4-archive-query (Ep06 / S2)

def cmd_run_archive_query(args):
    """Read a cd4-public run's archive back in place and prove it: partitions, exact id sets, class totals, the raw
    record, and the run's pause-to-alert. Writes a receipt under run/cd4-archive-query-<time>/."""

    from kitapi import Api, run_stamp
    from runner import command_doc, manifest
    source = args.run_id or latest_run()
    if not source:
        raise SystemExit("No cd4-public run yet: ./kit run cd4-public")
    m = manifest("cd4-archive-query")
    run_id = "cd4-archive-query-" + run_stamp()
    command = command_doc(Api(), "cd4-archive-query", {"run_id": run_id, "source_run": source,
                                                      "archive": f"s3://{ROOT}/"})
    files, rows = run_rows(source)
    fed = feed_records(source)
    expected = set(fed)
    ids = [event_id(r) for _, r in rows]
    partitioned = [p for p, _ in rows if PARTITION.search(p)]
    classes = {}
    for _, r in rows:
        classes[r.get("class_uid")] = classes.get(r.get("class_uid"), 0) + 1
    threat = next((r for _, r in sorted(rows, key=lambda pr: event_id(pr[1])) if r.get("class_uid") == 2004), None)
    raw_equal = bool(threat) and strip_nulls((threat.get("unmapped") or {}).get("source")) == fed.get(event_id(threat))
    gen = json.loads((receipts.RUN / source / "generator.json").read_text())
    pause_path = receipts.RUN / source / "pause_to_alert.json"
    pause = json.loads(pause_path.read_text()) if pause_path.exists() else gen.get("pause_to_alert") or {}
    threshold = int(str(pause.get("silence_after", "15s")).rstrip("s"))
    seconds = pause.get("pause_to_alert_seconds")
    checks = [
        receipts.check("archive objects sit under dt=/hour= partitions for every row of the run",
                       bool(rows) and len(partitioned) == len(rows), [len(partitioned), len(rows)]),
        receipts.check("archived rows = generated", len(rows) == len(expected), [len(rows), len(expected)]),
        receipts.check("archived event-id set = generated id set", set(ids) == expected,
                       {"missing": len(expected - set(ids)), "foreign": len(set(ids) - expected)}),
        receipts.check("no event id archived twice", len(ids) == len(set(ids)), len(ids) - len(set(ids))),
        receipts.check("rows grouped by OCSF class sum to generated", sum(classes.values()) == len(expected),
                       {str(k): v for k, v in sorted(classes.items(), key=lambda kv: str(kv[0]))}),
        receipts.check("a class 2004 threat's archived unmapped.source equals the record the feed published",
                       raw_equal, event_id(threat) if threat else None),
        receipts.check(f"pause-to-alert: the paused feed alerted in under {PAUSE_BOUND_FACTOR} x the monitor threshold "
                       f"(< {PAUSE_BOUND_FACTOR * threshold} s); measured {seconds} s",
                       pause.get("status") == "proven" and seconds is not None
                       and seconds < PAUSE_BOUND_FACTOR * threshold,
                       {"paused_feed": pause.get("paused_feed"), "seconds": seconds, "threshold_seconds": threshold,
                        "bound_seconds": PAUSE_BOUND_FACTOR * threshold}),
    ]
    generator = {"source_run": source, "tool": gen.get("tool"), "seed": gen.get("seed"),
                 "event_count": gen.get("event_count"), "corpus_sha256": gen.get("corpus_sha256")}
    flow = {"source_run": source, "archived_rows": len(rows), "distinct_ids": len(set(ids))}
    destination = {"object_archive": {"url": f"s3://{ROOT}/", "objects": len(files), "run_rows": len(rows),
                                      "by_class": {str(k): v for k, v in classes.items()}}}
    ok = receipts.write(run_id, command, generator, flow, destination, checks, [
        f"Archive s3://{ROOT}/ (local object store): {len(rows)} rows for {source} in dt=/hour= partitions; "
        f"{len(set(ids))} distinct ids = {len(expected)} generated",
        "By class: " + ", ".join(f"{k} {v}" for k, v in sorted(classes.items(), key=lambda kv: -kv[1])),
        f"Raw record back out of the archive for {event_id(threat) if threat else '-'}: "
        f"{'equal to' if raw_equal else 'DIFFERENT from'} the published line",
        f"Pause-to-alert ({pause.get('paused_feed')}): {seconds} s (threshold {pause.get('silence_after')})"],
        extra={"pause_to_alert": pause})
    raise SystemExit(0 if ok else 1)


def add_archive_query_run(sub):
    p = sub.add_parser("run-archive-query", help="prove a cd4-public run's archive in place (Ep06 / S2)")
    p.add_argument("--run-id")
    p.set_defaults(fn=cmd_run_archive_query)
