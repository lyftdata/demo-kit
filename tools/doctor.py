"""./kit doctor: the start card. Read-only; every section degrades to a one-line reason instead of failing.

URLs (from the .env host ports), licence and what it runs, Workers, deployments (kit-owned vs other), LyftData
Operator, and metrics freshness. On a long-running 3.0.2 Server, metrics intake can give up
(`capacity_retry_giveup`): per-job counters then stop moving and run readbacks wait for counters that never come.
The card flags that and names the fix (./kit restart: the Server only, state kept). The MCP probe runs after this,
on the host (./kit mcp --probe).
"""
import os
import re
import time
from datetime import datetime

import kit_operator
from kitapi import Api, ApiError

STALL_MARKERS = ("capacity_retry_giveup", "durable intake rejected")
# The precursor: at 80% of the observability evidence budget, counter flushes already lag (seen on a Server up for two days).
PRESSURE_MARKER = "observability transport evidence at or above"
PRESSURE_RE = re.compile(r"charged_rows=(\d+)/(\d+)")
STALL_WINDOW_S = 900


def port(name, default):
    return os.environ.get(name) or default


def urls():
    h = "http://127.0.0.1:"
    return [("LyftData UI", f"{h}{port('LYFTDATA_PORT', '3300')}  (user admin, password in secrets/admin-password)"),
            ("Mock SIEM readback", f"{h}{port('MOCK_SIEM_PORT', '3381')}/readback"),
            ("Mock webhook readback", f"{h}{port('MOCK_WEBHOOK_PORT', '3382')}/readback"),
            ("Object store (S3 API)", f"{h}{port('OBJECT_STORE_PORT', '3390')}"),
            ("confirmed-http intake", f"POST {h}{port('CONFIRMED_HTTP_PORT', '3392')}/orders"),
            ("Record store", f"{h}{port('RECORD_STORE_PORT', '3393')}/records")]


def section(fn, api):
    try:
        return fn(api)
    except ApiError as exc:
        where = str(exc.args[0]).split(": HTTP")[0] if exc.args else "the API"
        return [f"unavailable here (HTTP {exc.status} on {where})"]
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - the card never fails as a whole (login can SystemExit)
        return [f"unavailable: {type(exc).__name__}"]


def licence(api):
    from kit import licence_label   # the receipts' wording: an Enterprise evaluation never reads as plain Enterprise
    info = api.get("/api/license/show") or {}
    edition = ((info.get("product_edition") or {}).get("edition") or "community").lower()
    signed = bool(info.get("license_valid")) and edition != "community"
    lines = [licence_label(edition, signed)]
    off = info.get("features_disabled") or []
    if off:
        lines.append("not in this edition: " + ", ".join(sorted(off)))
    return lines


def workers(api):
    names = {w["worker"]: w.get("name") for w in (api.get("/api/workers/list") or {}).get("workers", [])}
    rows = api.get("/api/workers/status") or []
    if not rows:
        return ["none reported"]
    return [f"{names.get(w['worker_id']) or w['worker_id']}: {w.get('status')}, {w.get('lifecycle_state', '-')}"
            for w in rows]


def deployments(api):
    deps = (api.get("/api/deployments") or {}).get("deployments", [])
    if not deps:
        return ["none yet (./kit run quickstart-local, or any ./kit run …)"]
    items = (api.get("/api/deployments/workflows") or {}).get("items", [])
    wf = {w.get("id"): f"{w.get('name')}@{w.get('version')}" for w in items}
    category = {w.get("id"): (w.get("labels") or {}).get("category") for w in items}
    out = []
    for d in sorted(deps, key=lambda d: d["id"]):
        totals = (api.get(f"/api/deployments/{d['id']}/status") or {}).get("totals") or {}
        cat = category.get(d.get("workflow_id"))
        if cat == "demo-overlay":
            owner = "  [overlay: not part of the kit]"
        elif d["name"].startswith("kit-") or cat in ("demo-kit", "quickstart"):
            owner = ""
        else:
            owner = "  [not kit-owned: your own]"
        out.append(f"#{d['id']} {d['name']} ({wf.get(d.get('workflow_id'), '?')}): "
                   f"{totals.get('ready_assignments', '?')} ready, {totals.get('drifted_assignments', '?')} drift{owner}")
    return out


def operator(api):
    s = kit_operator.state(api)
    has_env = kit_operator.ENV.exists()
    if s["ready"]:
        return [f"ready: {s['provider']} {s['model']}, reasoning {s['reasoning']} "
                "(the first question asks for a one-time consent in the UI)"]
    if s["model"]:
        return [f"bound to {s['provider']} {s['model']} but not ready: phase {s['phase']}, {s['reasons']}"]
    hint = ("secrets/operator.env found: ./kit operator setup" if has_env
            else "off. To enable: put OPENAI_API_KEY=... in secrets/operator.env (chmod 600), then ./kit operator setup")
    return [hint]


def _age(row, now):
    """Seconds since the log row; an unreadable timestamp counts as old, so it can never raise a false alarm."""
    ts = (row.get("identity") or {}).get("timestamp") or ""
    try:
        return now - datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return STALL_WINDOW_S + 1


def metrics(api):
    rows = api.get("/api/workers/logs?num_records=400&reverse_order=true&log_level=WARN") or []
    now = time.time()
    recent = [r for r in rows if _age(r, now) <= STALL_WINDOW_S]
    for r in recent:
        if any(m in (r.get("msg") or "") for m in STALL_MARKERS):
            return [f"STALLED: metrics intake gave up {int(_age(r, now) // 60)} min ago; counters and run readbacks "
                    "will wait. Fix: ./kit restart (the Server only; state kept)"]
    for r in recent:
        msg = r.get("msg") or ""
        if PRESSURE_MARKER in msg:
            used = PRESSURE_RE.search(msg)
            share = (f" ({int(used.group(1)) * 100 // int(used.group(2))}% of the evidence budget)"
                     if used and int(used.group(2)) > 0 else "")
            return [f"UNDER PRESSURE{share}: per-job counters lag, so run readbacks can wait minutes. Before a demo: "
                    "./kit restart (the Server only; state kept)"]
    return ["fresh (no metrics-intake pressure or give-ups in the last 15 min)"]


def card(api):
    out = ["", "=== LyftData demo kit: start card ==="]
    for label, value in urls():
        out.append(f"  {label:<24}{value}")
    for title, fn in (("Licence", licence), ("Workers", workers), ("Deployments", deployments),
                      ("Operator", operator), ("Metrics", metrics)):
        out.append(f"{title}:")
        out += [f"  {line}" for line in section(fn, api)]
    return "\n".join(out)


def cmd_doctor(args):
    print(card(Api()))


def add_doctor_command(sub):
    sub.add_parser("doctor").set_defaults(fn=cmd_doctor)
