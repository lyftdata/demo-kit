"""./kit clean --yes: reset the demo state and keep the licence (presenter mode).

This half runs in kit-tools and only uses the API. It removes every deployment (kit-owned and overlays), deletes
the credentials that known overlays create, and empties the kit's input drops. ./kit then wipes the mocks' and the
object store's data volumes and prints the start card.

Never touched: the licence (no licence call is made, so nothing is deactivated, re-activated or printed), the
Server's state volume, users, Catalog imports, receipts and secrets/. Every ./kit run … rebuilds what it needs.
"""
import json
import pathlib
import shutil

import deploy
from kitapi import Api, ApiError

INPUT = pathlib.Path("/kit/input")
# Credentials created by optional overlays (for example Sentinel ingestion and its local stand-in).
OVERLAY_CREDENTIALS = ("sentinel-logs-ingestion", "sentinel-standin-ingestion")


def _listed(doc, key):
    if isinstance(doc, dict):
        return doc.get(key) or []
    return doc if isinstance(doc, list) else []


def clean(api, input_root=INPUT):
    removed = {"deployments": [], "credentials": [], "input_files": 0}
    try:
        deps = (api.get("/api/deployments") or {}).get("deployments", [])
    except ApiError:
        deps = []   # no Deployment Manager in this edition (anonymous Community)
    for d in sorted(deps, key=lambda d: d["id"]):
        deploy.remove(api, d["id"])
        removed["deployments"].append(f"#{d['id']} {d['name']}")
    try:
        creds = _listed(api.get("/api/credential-manager/tenants/default/credentials"), "credentials")
    except ApiError:
        creds = []   # no Credentials Manager in this edition
    for c in creds:
        if c.get("name") in OVERLAY_CREDENTIALS:
            try:
                api.post(f"/api/credential-manager/credentials/{c['id']}/revoke", {})
            except ApiError:
                pass   # already revoked, or never activated
            api.call("DELETE", f"/api/credential-manager/credentials/{c['id']}")
            removed["credentials"].append(c["name"])
    if input_root.exists():
        for entry in input_root.iterdir():
            if entry.is_dir():
                removed["input_files"] += sum(1 for p in entry.rglob("*") if p.is_file())
                shutil.rmtree(entry, ignore_errors=True)
            else:
                entry.unlink(missing_ok=True)
                removed["input_files"] += 1
    return removed


def cmd_clean(_args):
    removed = clean(Api())
    print(f"[kit] removed {len(removed['deployments'])} deployment(s): "
          f"{', '.join(removed['deployments']) or 'none'}")
    if removed["credentials"]:
        print(f"[kit] removed overlay credential(s): {', '.join(removed['credentials'])}")
    print(f"[kit] emptied the input drops ({removed['input_files']} file(s))")
    print(json.dumps({"licence": "untouched"}))


def add_clean_command(sub):
    sub.add_parser("clean").set_defaults(fn=cmd_clean)
