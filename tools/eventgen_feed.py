"""Eventgen sidecar: run Product eventgen and publish the corpus to the file drop.

The generator is Product `eventgen` (the `lyftdemo eventgen generate` command).
It is not shipped in this repository or in the Product image (EVENTGEN.md).
You supply the binary (EVENTGEN_BIN, mounted into the container) and its
SHA-256 in an untracked local allowlist (EVENTGEN_ALLOWLIST, default
local/eventgen-allowlist.json in your checkout). This script never fabricates
events: without a binary, an allowlist or a matching digest it stops before
anything is published.

Counts fail closed: the parsed row count, eventgen's own reported count and
the requested count must be equal, and must meet the manifest's
`datagen.min_events`.

Each event's `event.id` is replaced with `<run_id>-<index>` so destination
readbacks can prove exact set membership for this run; the eventgen receipt
(SHA-256 of the unmodified corpus) and the SHA-256 of the published corpus
are both recorded.
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ALLOWLIST = pathlib.Path(os.environ.get("EVENTGEN_ALLOWLIST", "/kit/repo/local/eventgen-allowlist.json"))
RUN = pathlib.Path(os.environ.get("KIT_RUN_DIR", "/kit/run"))
DROP = pathlib.Path(os.environ.get("KIT_INPUT_DIR", "/kit/input")) / "cd4-public"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    sys.exit(f"[eventgen] {msg} No events were published. See EVENTGEN.md.")


def pinned_digests():
    if not ALLOWLIST.is_file():
        fail(f"No local allowlist at {ALLOWLIST}: list the SHA-256 of the eventgen binary you supply there.")
    try:
        data = json.loads(ALLOWLIST.read_text())
        return {p["sha256"].lower() for p in data["binaries"]}
    except (ValueError, KeyError, TypeError, AttributeError):
        fail(f'{ALLOWLIST} is not a valid allowlist ({{"binaries": [{{"sha256": "..."}}]}}).')


def check_counts(requested, reported, parsed, minimum):
    """Every count must agree and meet the manifest minimum; returns a list of problems."""
    problems = []
    if not (parsed == reported == requested):
        problems.append(f"count mismatch: requested {requested}, eventgen reported {reported}, parsed {parsed}")
    if parsed < minimum:
        problems.append(f"{parsed} events is below the manifest minimum of {minimum}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--count", type=int)
    parser.add_argument("--seed", type=int)
    args = parser.parse_args()
    spec = json.loads(pathlib.Path(args.manifest).read_text())["datagen"]
    count = spec["count"] if args.count is None else args.count
    seed = spec["seed"] if args.seed is None else args.seed
    minimum = int(spec["min_events"])
    if count < minimum:
        fail(f"--count {count} is below the manifest minimum of {minimum}.")
    binary = pathlib.Path(os.environ.get("EVENTGEN_BIN", "/kit/bin/lyftdemo"))
    if not binary.is_file():
        fail(f"Product eventgen is not available (no binary at {binary}).")
    digest = sha256(binary)
    if digest not in pinned_digests():
        fail(f"{binary} SHA-256 {digest} is not listed in {ALLOWLIST}.")

    run_dir = RUN / args.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=run_dir) as tmp:
        raw = pathlib.Path(tmp) / "eventgen.jsonl"
        result = subprocess.run([str(binary), "eventgen", "generate", spec["generator"], "--scenario", spec["scenario"],
                                 "--count", str(count), "--seed", str(seed), "--output", str(raw), "--json"],
                                capture_output=True, text=True)
        if result.returncode != 0:
            fail(f"eventgen exited {result.returncode}.")
        try:
            receipt = json.loads(result.stdout)["receipt"]
            reported = int(receipt["event_count"])
        except (ValueError, KeyError, TypeError):
            fail("eventgen did not print a JSON receipt with event_count.")
        if not raw.is_file() or sha256(raw) != receipt.get("sha256"):
            fail("eventgen output does not match the SHA-256 in its own receipt.")
        rows = [json.loads(line) for line in raw.read_text().splitlines() if line.strip()]
    problems = check_counts(count, reported, len(rows), minimum)
    if problems:
        fail("; ".join(problems) + ".")
    ids = []
    for index, row in enumerate(rows):
        event = row.setdefault("event", {})
        event["generator_id"] = event.get("id")
        event["id"] = f"{args.run_id}-{index:04d}"
        ids.append(event["id"])
    payload = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows).encode()

    DROP.mkdir(parents=True, exist_ok=True)
    part = DROP / f".{args.run_id}.jsonl.part"
    part.write_bytes(payload)
    os.chmod(part, 0o644)
    final = DROP / f"{args.run_id}.jsonl"
    part.rename(final)   # atomic publish; the source glob only matches *.jsonl
    receipt.pop("output_path", None)
    generator = {
        "tool": "Product eventgen (lyftdemo eventgen generate)",
        "binary_sha256": digest,
        "binary_pin_source": "user-supplied local allowlist (not part of this repository)",
        "eventgen_receipt": receipt,
        "requested_count": count,
        "reported_count": reported,
        "parsed_count": len(rows),
        "min_events": minimum,
        "event_count": len(rows),
        "published": {"path": str(final), "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload),
                      "modification": "event.id set to <run_id>-<index>; eventgen's id kept as event.generator_id"},
        "event_ids": ids,
        "synthetic": True,
    }
    (run_dir / "generator.json").write_text(json.dumps(generator, indent=2) + "\n")
    print(f"[eventgen] {len(rows)} {spec['generator']}/{spec['scenario']} events (seed {seed}, "
          f"requested {count} = reported {reported} = parsed {len(rows)}, minimum {minimum}; "
          f"eventgen sha256 {receipt['sha256'][:12]}) published to {final.name}", file=sys.stderr)


if __name__ == "__main__":
    main()
