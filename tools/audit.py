"""./kit audit: export the Server's forwarded audit chain and check its links (R2, day-2 operations).

On an edition with audit forwarding (Standard, Enterprise or an Enterprise evaluation: the `audit-logs` feature), the
Server forwards each audit event into its log stream as
    audit_chain sequence=N previous_hash=H0 hash=H1 level=L message=M
starting from sequence 0 (previous_hash all zeros) when the Server starts. It is a forwarded, per-session, unkeyed
SHA-256 chain: it restarts with the Server, it is not a signature or a WORM store, and in 3.x it is verified externally
(this tool). It makes tampering and gaps visible. Audit forwarding needs Standard, Enterprise or an Enterprise evaluation.

This reads the latest chain run back through the API (GET /api/workers/logs with log_level=TRACE: 3.0.2 stores some
audited reads, such as user-list reads, at TRACE, and the endpoint's default level hides them), writes it as NDJSON and checks the link
invariant: records are contiguous from 0, and every record's previous_hash equals the prior record's hash, so
links = records - 1 and 0 broken. It does not recompute hashes (the canonical hash input is not published).
"""
import json
import re
from datetime import datetime

import receipts
from kitapi import SAST, Api

PATTERN = re.compile(r"audit_chain sequence=(\d+) previous_hash=([0-9a-f]{64}) hash=([0-9a-f]{64}) level=(\S+) "
                     r"message=(.*)", re.S)
ZERO = "0" * 64


def current_run(rows):
    """The current Server session's chain from log rows read newest first: collect records until sequence 0 (the
    session's first record), then return them oldest first. Older sessions, which reuse sequence numbers, are left out."""
    out = []
    for row in rows:
        m = PATTERN.match(str(row.get("msg", "")))
        if not m:
            continue
        out.append({"sequence": int(m.group(1)), "previous_hash": m.group(2), "hash": m.group(3),
                    "level": m.group(4), "message": m.group(5).strip(),
                    "timestamp": (row.get("identity") or {}).get("timestamp")})
        if out[-1]["sequence"] == 0:
            break
    return list(reversed(out))


def check_links(chain):
    broken, gaps = [], []
    for prev, cur in zip(chain, chain[1:]):
        if cur["sequence"] != prev["sequence"] + 1:
            gaps.append(f"{prev['sequence']} -> {cur['sequence']}")
        if cur["previous_hash"] != prev["hash"]:
            broken.append(cur["sequence"])
    starts_at_zero = bool(chain) and chain[0]["sequence"] == 0 and chain[0]["previous_hash"] == ZERO
    return {"records": len(chain), "links": max(len(chain) - 1, 0), "broken": broken, "gaps": gaps,
            "starts_at_zero": starts_at_zero}


def cmd_audit(args):
    api = Api()
    stamp = datetime.now(SAST).strftime("%Y%m%dT%H%M%S")
    run_id = f"audit-chain-{stamp}"
    command = command_doc_safe(api, run_id)
    rows = api.get(f"/api/workers/logs?num_records={args.records}&reverse_order=true&log_level=TRACE") or []
    chain = current_run(rows)
    if not chain:
        print("[kit] No audit_chain records in the Server's log stream. Audit forwarding needs an edition with the "
              "audit-logs feature (Standard, Enterprise or an Enterprise evaluation), and it starts when the Server "
              "starts: after activating such a licence, restart the Server (./kit down && ./kit up).")
        raise SystemExit(1)
    result = check_links(chain)
    path = receipts.run_dir(run_id) / "chain.ndjson"
    path.write_text("".join(json.dumps(r) + "\n" for r in chain))
    print(f"[kit] exported {result['records']} audit_chain records "
          f"(sequence {chain[0]['sequence']}..{chain[-1]['sequence']}) to run/{run_id}/chain.ndjson")
    for r in chain[:args.show]:
        print(f"  seq {r['sequence']:>3}  previous_hash {r['previous_hash'][:12]}…  hash {r['hash'][:12]}…  {r['message'][:60]}")
    if len(chain) > args.show:
        print(f"  … {len(chain) - args.show} more")
    checks = [
        receipts.check("the chain starts at sequence 0 with an all-zero previous_hash", result["starts_at_zero"],
                       chain[0]["sequence"]),
        receipts.check("sequences are contiguous", not result["gaps"], result["gaps"]),
        receipts.check("every previous_hash equals the prior record's hash (links = records - 1, 0 broken)",
                       not result["broken"], {"links": result["links"], "broken": result["broken"]}),
    ]
    lines = [f"Audit chain: {result['records']} records, {result['links']} links, {len(result['broken'])} broken, "
             f"{len(result['gaps'])} gaps (forwarded, per-session, unkeyed SHA-256 chain: restarts with the Server; "
             "not a signature or WORM store; verified externally in 3.x)"]
    ok = receipts.write(run_id, command, {"kind": "server-audit-chain", "records_read": args.records},
                        {"source": "GET /api/workers/logs?log_level=TRACE", "chain": "audit_chain"},
                        {"file": f"run/{run_id}/chain.ndjson", **result}, checks, lines)
    raise SystemExit(0 if ok else 1)


def command_doc_safe(api, run_id):
    from kit import licence_info, licence_label, product_version
    import os
    edition, signed = licence_info(api)
    return {"scenario": "audit-chain", "status": "ready", "status_label": "audit chain export and link check",
            "product_version": product_version(api), "image_digest": os.environ.get("KIT_IMAGE_DIGEST", "unknown"),
            "kit_revision": receipts.kit_revision(), "licence": licence_label(edition, signed),
            "started_sast": datetime.now(SAST).isoformat(timespec="seconds"), "run_id": run_id}


def add_audit_command(sub):
    p = sub.add_parser("audit")
    p.add_argument("--records", type=int, default=5000, help="log rows to read back (newest first)")
    p.add_argument("--show", type=int, default=8, help="chain records to print")
    p.set_defaults(fn=cmd_audit)
