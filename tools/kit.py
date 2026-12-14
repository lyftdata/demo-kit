"""Kit runner entry point (runs inside the kit-tools container)."""
import argparse
import hashlib
import json
import os
import pathlib
import sys

sys.path.insert(0, "/kit/repo/tools")

from kitapi import Api, kit_tz, now_iso  # noqa: E402

REPO = pathlib.Path("/kit/repo")
RUN = pathlib.Path("/kit/run")


def licence_info(api):
    info = api.get("/api/license/show") or {}
    edition = ((info.get("product_edition") or {}).get("edition") or "community").lower()
    signed = bool(info.get("license_valid")) and edition != "community"
    return edition, signed


def licence_label(edition, signed):
    """Receipt label. A dev-local licence is never presented as a Community+ proof."""
    source = os.environ.get("KIT_LICENCE_SOURCE", "user")
    if not signed:
        return "Community (no signed licence)"
    if edition == "enterprise":
        suffix = " (dev)" if source == "dev-local" else ""
        return f"Enterprise evaluation{suffix}, Community+ fit not proven"
    if edition in ("community_plus", "community-plus", "communityplus"):
        return "Community+"
    return f"{edition} licence, Community+ fit not proven"


def cmd_licence(args):
    edition, signed = licence_info(Api())
    if not args.quiet:
        print(json.dumps({"edition": edition, "signed": signed, "label": licence_label(edition, signed)}))
    sys.exit(0 if signed else 1)


def product_version(api):
    for route in ("/api/server/info", "/api/version"):
        try:
            info = api.get(route)
        except Exception:  # noqa: BLE001 - try the next route
            continue
        if isinstance(info, dict):
            for key in ("version", "server_version", "app_version"):
                if info.get(key):
                    return str(info[key])
    return "unknown"


def cmd_bootstrap_receipt(args):
    """Check the catalog-init JSON (spec section 9 item 2) and record it."""
    text = sys.stdin.read()
    result = json.loads(text)
    bundle_path = REPO / f"catalog/{args.bundle}.json"
    bundle = json.loads(bundle_path.read_text())
    expected = {kind.rstrip("s"): len(items) for kind, items in bundle["items"].items()}
    checks = []
    for field in ("disabled_incompatible", "skipped"):
        checks.append({"name": f"{field} is empty", "passed": not result.get(field), "observed": result.get(field)})
    missing = result.get("missing_features")
    checks.append({"name": "missing_features absent or empty", "passed": not missing, "observed": missing})
    for kind, count in expected.items():
        seen = sum((result.get(k) or {}).get(kind, 0) for k in ("created", "updated", "unchanged"))
        checks.append({"name": f"{kind}: created + updated + unchanged = {count}", "passed": seen == count, "observed": seen})
    checks.append({"name": "bundle_id matches the pinned bundle", "passed": result.get("bundle_id") == bundle["bundle_id"],
                   "observed": result.get("bundle_id")})
    api = Api()
    edition, signed = licence_info(api)
    receipt = {
        "schema": "kit-bootstrap-receipt/v2",
        "at": now_iso(),
        "product_version": product_version(api),
        "image_digest": os.environ.get("KIT_IMAGE_DIGEST", "unknown"),
        "licence": licence_label(edition, signed),
        "bundle_file_sha256": hashlib.sha256(bundle_path.read_bytes()).hexdigest(),
        "bundle_id": bundle["bundle_id"],
        "catalog_items": sorted(f"{k}:{i['name']}@{i['version']}" for k, xs in bundle["items"].items() for i in xs),
        "import_result": result,
        "checks": checks,
        "passed": all(c["passed"] for c in checks),
    }
    RUN.mkdir(parents=True, exist_ok=True)
    name = "bootstrap-receipt.json" if args.bundle == "demo-bundle" else f"bootstrap-receipt-{args.bundle}.json"
    (RUN / name).write_text(json.dumps(receipt, indent=2) + "\n")
    state = "PASS" if receipt["passed"] else "FAIL"
    print(f"[kit] Catalog import {state}: {receipt['bundle_id']} "
          f"(created {result.get('created')}, unchanged {result.get('unchanged')})", file=sys.stderr)
    sys.exit(0 if receipt["passed"] else 1)


EDITION_SCOPE = {
    False: ("standalone Jobs, Run & Trace, Secrets, the built-in Worker and MCP. Workflows, the Deployment "
            "Manager, the Catalog and the Credentials Manager need a signed licence: ./kit activate "
            "(free self-serve Community+)."),
    True: "standalone Jobs plus Workflows, the Deployment Manager, the Catalog and the Credentials Manager.",
}


def cmd_status(_args):
    api = Api()
    edition, signed = licence_info(api)
    print(f"edition: {licence_label(edition, signed)}")
    print(f"  runs: {EDITION_SCOPE[signed]}")
    bootstraps = sorted(RUN.glob("bootstrap-receipt*.json"))
    for bootstrap in bootstraps:
        doc = json.loads(bootstrap.read_text())
        print(f"catalog bundle: {doc['bundle_id'][:48]}... imported {doc.get('at') or doc.get('at_sast', '?')} "
              f"({'PASS' if doc['passed'] else 'FAIL'})")
    if not bootstraps:
        print("catalog bundles: not imported" + ("" if signed else " (needs a signed licence)"))
    runs = sorted(p.parent.name for p in RUN.glob("*/receipt.json"))
    print("receipts: " + (", ".join(runs) if runs else "none"))


def cmd_api(args):
    body = json.loads(args.body) if args.body else None
    print(json.dumps(Api().call(args.method, args.route, body), indent=1))


def main():
    kit_tz()   # a bad KIT_TZ in .env stops here, before any command runs
    from runner import add_run_commands  # noqa: E402
    from gate import add_gate_command  # noqa: E402
    from agent_harness import add_harness_commands  # noqa: E402
    from splunk_migrate.live_test import add_splunk_migrate_commands  # noqa: E402
    from query import add_query_command, add_archive_query_run  # noqa: E402
    from confirmed_http import add_confirmed_http_run  # noqa: E402
    from day2 import add_day2_commands  # noqa: E402
    from audit import add_audit_command  # noqa: E402
    from edge_alerts import add_edge_alerts_commands  # noqa: E402
    from doctor import add_doctor_command  # noqa: E402
    from kit_operator import add_operator_commands  # noqa: E402
    from clean import add_clean_command  # noqa: E402

    parser = argparse.ArgumentParser(prog="kit-tools")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("licence")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_licence)
    p = sub.add_parser("bootstrap-receipt")
    p.add_argument("--bundle", default="demo-bundle", choices=["demo-bundle", "security-bundle"])
    p.set_defaults(fn=cmd_bootstrap_receipt)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    p = sub.add_parser("api", help="developer passthrough: METHOD ROUTE [JSON]")
    p.add_argument("method")
    p.add_argument("route")
    p.add_argument("body", nargs="?")
    p.set_defaults(fn=cmd_api)
    add_run_commands(sub)
    add_gate_command(sub)
    add_harness_commands(sub)
    add_splunk_migrate_commands(sub)
    add_query_command(sub)
    add_archive_query_run(sub)
    add_confirmed_http_run(sub)
    add_day2_commands(sub)
    add_audit_command(sub)
    add_edge_alerts_commands(sub)
    add_doctor_command(sub)
    add_operator_commands(sub)
    add_clean_command(sub)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
