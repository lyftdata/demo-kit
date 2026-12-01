"""Run receipts (spec section 6): command, generator, flow, destination, checks, receipt.txt."""
import json
import os
import pathlib

from kitapi import now_sast

RUN = pathlib.Path("/kit/run")
REPO = pathlib.Path("/kit/repo")


def run_dir(run_id):
    path = RUN / run_id
    path.mkdir(parents=True, exist_ok=True)
    return path


def check(name, passed, observed=None):
    return {"name": name, "passed": bool(passed), "observed": observed}


def write(run_id, command, generator, flow, destination, checks, summary_lines, extra=None):
    """extra: additional top-level receipt fields (each also written as <key>.json)."""
    extra = extra or {}
    path = run_dir(run_id)
    first_failure = next((c["name"] for c in checks if not c["passed"]), None)
    checks_doc = {"passed": first_failure is None, "first_failure": first_failure, "assertions": checks}
    command = dict(command, ended_sast=now_sast())
    docs = {"command.json": command, "generator.json": generator, "flow.json": flow,
            "destination.json": destination, "checks.json": checks_doc,
            **{f"{k}.json": v for k, v in extra.items()}}
    for name, doc in docs.items():
        (path / name).write_text(json.dumps(doc, indent=2) + "\n")
    receipt = {"schema": "demo-receipt/v1", "run_id": run_id, "command": command, "generator": generator,
               "flow": flow, "destination": destination, "checks": checks_doc, **extra}
    (path / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    verdict = "PASS" if first_failure is None else f"FAIL (first failure: {first_failure})"
    text = [f"{command['scenario']} run {run_id}: {verdict}",
            f"Status: {command.get('status_label', 'unlabelled')}",
            f"Licence: {command['licence']}",
            f"Product {command['product_version']} image {command['image_digest']}",
            "Data: synthetic, generated locally; no production data.",
            *summary_lines]
    (path / "receipt.txt").write_text("\n".join(text) + "\n")
    print("\n".join(text))
    return first_failure is None


def kit_revision():
    head = REPO / ".git/HEAD"
    try:
        ref = head.read_text().strip()
        if ref.startswith("ref: "):
            target = REPO / ".git" / ref[5:]
            if target.exists():
                return target.read_text().strip()[:12]
            packed = (REPO / ".git/packed-refs").read_text()
            for line in packed.splitlines():
                if line.endswith(ref[5:]):
                    return line.split()[0][:12]
        return ref[:12]
    except OSError:
        return os.environ.get("KIT_REVISION", "unknown")
