"""CLI entry point for `./kit splunk-migrate` (zero external Python dependencies)."""
import argparse
import json
import pathlib
import sys

# Support invocation both as `python3 -m tools.splunk_migrate.cli` and `python3 tools/splunk_migrate/cli.py`
_TOOLS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from splunk_migrate.conf_parser import load_splunk_etc  # noqa: E402
from splunk_migrate.generator import (  # noqa: E402
    DEFAULT_AXIOM_EDGE_DOMAIN,
    OUTPUT_MODES,
    GenerateOptions,
    generate_bundle,
    render_markdown_report,
)
from splunk_migrate.model import analyze_bundle  # noqa: E402
from splunk_migrate.verifier import verify_bundle  # noqa: E402

REPO_ROOT = _TOOLS_DIR.parent
SAMPLE_FIXTURE = REPO_ROOT / "fixtures" / "splunk-enterprise-sample" / "etc"
DEFAULT_DEMO_OUT = REPO_ROOT / "run" / "splunk-migrate-demo"


def _add_gen_flags(parser):
    parser.add_argument(
        "--output-mode",
        choices=OUTPUT_MODES,
        default="axiom-ingest",
        help="Target sink mode: axiom-ingest (default, http-post), axiom-hec (splunk-hec), or mock-siem (local demo-kit).",
    )
    parser.add_argument(
        "--axiom-edge-domain",
        default=DEFAULT_AXIOM_EDGE_DOMAIN,
        help=f"Axiom edge domain (default: {DEFAULT_AXIOM_EDGE_DOMAIN}).",
    )
    parser.add_argument(
        "--dual-ship",
        action="store_true",
        help="Also emit dual-ship cutover Workflows cloning events to both Axiom and legacy Splunk HEC.",
    )
    parser.add_argument(
        "--archive-s3",
        action="store_true",
        help="Include a 100%% S3/Parquet archive leg inside dual-ship Workflows.",
    )
    parser.add_argument(
        "--ocsf",
        action="store_true",
        help="Tag security streams for OCSF 1.8.0 -> Axiom Portal CIM bridge (index=cim_<dataset>).",
    )


def _options_from_args(args):
    return GenerateOptions(
        output_mode=args.output_mode,
        axiom_edge_domain=args.axiom_edge_domain,
        dual_ship_splunk=args.dual_ship,
        archive_s3=args.archive_s3,
        ocsf=args.ocsf,
    )


def cmd_inspect(args):
    bundle = load_splunk_etc(args.splunk_dir)
    plan = analyze_bundle(bundle, repo_root=REPO_ROOT)
    opts = GenerateOptions()
    if args.json:
        payload = {
            "etc_root": plan.etc_root,
            "files_read": plan.files_read,
            "counts": plan.counts(),
            "serverclasses": [
                {
                    "name": s.name,
                    "group_name": s.group_name,
                    "whitelists": s.whitelists,
                    "blacklists": s.blacklists,
                    "machine_types": s.machine_types,
                    "apps": s.apps,
                }
                for s in plan.serverclasses
            ],
            "datasets": [
                {
                    "splunk_index": d.splunk_index,
                    "axiom_dataset": d.axiom_dataset,
                    "remapped": d.remapped,
                    "sourcetypes": d.sourcetypes,
                    "ocsf_cim_candidate": d.ocsf_cim_candidate,
                }
                for d in plan.datasets
            ],
            "inputs": [
                {
                    "scope": i.scope,
                    "stanza": i.stanza,
                    "kind": i.kind,
                    "sourcetype": i.sourcetype,
                    "index": i.index,
                    "axiom_dataset": i.axiom_dataset,
                    "status": i.status,
                    "job_name": i.job_name,
                    "placement_groups": i.placement_groups,
                    "notes": i.notes,
                }
                for i in plan.inputs
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(render_markdown_report(plan, opts))
    return 0


def cmd_generate(args):
    bundle = load_splunk_etc(args.splunk_dir)
    plan = analyze_bundle(bundle, repo_root=REPO_ROOT)
    opts = _options_from_args(args)
    manifest = generate_bundle(plan, args.out, opts)
    verification = verify_bundle(args.out, repo_root=REPO_ROOT)
    c = manifest["counts"]
    print(
        f"[splunk-migrate] Generated bundle in {args.out}\n"
        f"  Conf files read: {len(manifest['files_read'])} | ServerClasses: {c['serverclasses']} | "
        f"Axiom datasets: {c['datasets']}\n"
        f"  Inputs: {c['green']} GREEN, {c['amber']} AMBER, {c['red']} RED ({c['disabled']} disabled skipped)\n"
        f"  Jobs written: {len(manifest['jobs'])} | Dual-ship workflows: {len(manifest['workflows'])} | "
        f"Search-time retained on SH: {c['search_time_retained']}\n"
        f"  Offline DSL verify: {'PASS' if verification['passed'] else 'FAIL'} "
        f"({verification['jobs_checked']} jobs, {verification['datasets_checked']} datasets, "
        f"{len(verification['errors'])} errors, {len(verification['warnings'])} warnings)\n"
        f"  Read first: {pathlib.Path(args.out) / 'REPORT.md'}\n"
        f"  Axiom Portal setup: {pathlib.Path(args.out) / 'axiom' / 'splunk-portal-setup.md'}\n"
        f"  MCP refinement prompt: {pathlib.Path(args.out) / 'mcp' / 'refinement-prompt.md'}"
    )
    if not verification["passed"]:
        for err in verification["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
        return 1
    return 0


def cmd_verify(args):
    result = verify_bundle(args.bundle_dir, repo_root=REPO_ROOT)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "PASS" if result["passed"] else "FAIL"
        print(
            f"[splunk-migrate] Verify {status}: {result['jobs_checked']} jobs, "
            f"{result['datasets_checked']} datasets, "
            f"{len(result['errors'])} errors, {len(result['warnings'])} warnings"
        )
        for err in result["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
        for warn in result["warnings"]:
            print(f"  WARN: {warn}", file=sys.stderr)
    return 0 if result["passed"] else 1


def cmd_demo(args):
    if not SAMPLE_FIXTURE.is_dir():
        print(f"[splunk-migrate] Sample fixture not found: {SAMPLE_FIXTURE}", file=sys.stderr)
        return 1
    args.splunk_dir = str(SAMPLE_FIXTURE)
    if not args.out:
        args.out = str(DEFAULT_DEMO_OUT)
    return cmd_generate(args)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="kit splunk-migrate",
        description="Read Splunk Deployment Server & Forwarder configs and generate a LyftData -> Axiom -> Axiom Portal for Splunk migration bundle.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect a Splunk etc/ snapshot and print a migration readiness report.")
    p_ins.add_argument("splunk_dir", help="Path to a read-only Splunk $SPLUNK_HOME/etc, deployment-apps, or app directory.")
    p_ins.add_argument("--json", action="store_true", help="Output machine-readable JSON instead of Markdown.")
    p_ins.set_defaults(fn=cmd_inspect)

    p_gen = sub.add_parser("generate", help="Generate LyftData 3.0.2 jobs/workflows, placement groups, and Axiom Portal cutover kit.")
    p_gen.add_argument("splunk_dir", help="Path to a read-only Splunk $SPLUNK_HOME/etc, deployment-apps, or app directory.")
    p_gen.add_argument("--out", required=True, help="Output directory for the generated migration bundle.")
    _add_gen_flags(p_gen)
    p_gen.set_defaults(fn=cmd_generate)

    p_ver = sub.add_parser("verify", help="Validate a generated migration bundle offline against LyftData 3.0.2 DSL & hygiene rules.")
    p_ver.add_argument("bundle_dir", help="Path to a generated migration bundle directory.")
    p_ver.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_ver.set_defaults(fn=cmd_verify)

    p_demo = sub.add_parser("demo", help="Run an instant end-to-end migration on the bundled synthetic Splunk enterprise fixture.")
    p_demo.add_argument("--out", default="", help="Output directory (default: run/splunk-migrate-demo, gitignored).")
    _add_gen_flags(p_demo)
    p_demo.set_defaults(fn=cmd_demo)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
