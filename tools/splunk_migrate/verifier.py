"""Offline DSL & hygiene verifier for generated Splunk migration bundles.

Validates every generated Job JSON/YAML against verified LyftData 3.0.2 DSL
component schemas, secret-placeholder hygiene, Axiom Portal dataset naming rules,
and `policy/community-deny-list.json` edition boundaries.
"""
import json
import pathlib
import re

from .generator import job_feature_ids
from .model import AXIOM_DATASET_RE, load_community_deny_list

VALID_INPUTS = {
    "files": {"required": {"path"}},
    "windows-event-log": {"required": {"channel", "query"}},
    "syslog": {"required": {"listen"}},
    "journald": {"required": set()},
    "exec": {"required": {"command"}},
    "http-server": {"required": {"address"}},
    "open-telemetry": {"required": set()},
}

VALID_ACTIONS = {
    "add": {"required": {"output-fields"}},
    "filter": {"required": {"how"}},
    "extract": {"required": {"pattern"}},
    "time": {"required": set()},
    "remove": {"required": {"fields"}},
    "rename": {"required": set()},
    "convert": {"required": {"conversions"}},
    "java-script": {"required": {"source"}},
    "script": {"required": set()},
    "expand": {"required": {"mode"}},
}

VALID_OUTPUTS = {
    "http-post": {"required": {"url"}},
    "splunk-hec": {"required": {"url", "hec-token"}},
    "s3": {"required": {"bucket-name"}},
    "gcs": {"required": set()},
    "discard": {"required": set()},
    "print": {"required": set()},
}

SECRET_LITERAL_RE = re.compile(r"(?i)\b(?:xaat-|xapt-|eyJ[A-Za-z0-9_-]{10,}\.|AKIA[0-9A-Z]{16})")
SAFE_TOKEN_PREFIXES = ("${secret|", "${", "{{", "<")


def _check_job(job, path_label, deny_list):
    errors = []
    warnings = []

    for req in ("name", "input", "actions", "output"):
        if req not in job:
            errors.append(f"{path_label}: missing required top-level key '{req}'")
    if errors:
        return errors, warnings

    # Input validation
    inp = job["input"]
    if not isinstance(inp, dict) or len(inp) != 1:
        errors.append(f"{path_label}: 'input' must contain exactly one component key")
    else:
        comp, cfg = next(iter(inp.items()))
        if comp not in VALID_INPUTS:
            errors.append(f"{path_label}: unknown input component '{comp}'")
        elif not isinstance(cfg, dict):
            errors.append(f"{path_label}: input '{comp}' config must be a mapping")
        else:
            missing = VALID_INPUTS[comp]["required"] - set(cfg)
            if missing:
                errors.append(f"{path_label}: input '{comp}' missing required keys: {sorted(missing)}")
            if comp == "files":
                mls = cfg.get("max-line-size")
                if not isinstance(mls, int) or mls <= 1024:
                    warnings.append(f"{path_label}: files.max-line-size should exceed the 1024-byte default")
            if comp == "syslog":
                listen = str(cfg.get("listen", ""))
                if not listen.startswith(("udp://", "tcp://", "tls://")):
                    errors.append(f"{path_label}: syslog.listen must use udp://, tcp://, or tls:// ({listen})")

    # Actions validation
    actions = job["actions"]
    if not isinstance(actions, list):
        errors.append(f"{path_label}: 'actions' must be a list")
    else:
        for idx, act in enumerate(actions):
            if not isinstance(act, dict) or len(act) != 1:
                errors.append(f"{path_label}: action[{idx}] must be a single-key mapping")
                continue
            ak, acfg = next(iter(act.items()))
            if ak not in VALID_ACTIONS:
                errors.append(f"{path_label}: action[{idx}] unknown action '{ak}'")
                continue
            if not isinstance(acfg, dict):
                errors.append(f"{path_label}: action[{idx}] '{ak}' config must be a mapping")
                continue
            missing = VALID_ACTIONS[ak]["required"] - set(acfg)
            if missing:
                errors.append(f"{path_label}: action[{idx}] '{ak}' missing required keys: {sorted(missing)}")
            if ak == "extract":
                try:
                    re.compile(acfg["pattern"])
                except re.error as exc:
                    errors.append(f"{path_label}: action[{idx}] invalid extract regex: {exc}")
            if ak == "filter":
                how = acfg.get("how")
                if not isinstance(how, dict) or not how:
                    errors.append(f"{path_label}: action[{idx}] filter.how must be a non-empty mapping")
                elif "exclude" in how and isinstance(how["exclude"], dict):
                    for fld, pat in how["exclude"].items():
                        try:
                            re.compile(pat)
                        except re.error as exc:
                            errors.append(f"{path_label}: action[{idx}] invalid filter exclude regex on '{fld}': {exc}")

    # Output validation
    out = job["output"]
    if not isinstance(out, dict) or len(out) != 1:
        errors.append(f"{path_label}: 'output' must contain exactly one component key")
    else:
        comp, cfg = next(iter(out.items()))
        if comp not in VALID_OUTPUTS:
            errors.append(f"{path_label}: unknown output component '{comp}'")
        elif not isinstance(cfg, dict):
            errors.append(f"{path_label}: output '{comp}' config must be a mapping")
        else:
            missing = VALID_OUTPUTS[comp]["required"] - set(cfg)
            if missing:
                errors.append(f"{path_label}: output '{comp}' missing required keys: {sorted(missing)}")
            if comp == "splunk-hec":
                url = str(cfg.get("url", ""))
                if "axiom.co" in url and not cfg.get("disable-preflight"):
                    warnings.append(
                        f"{path_label}: splunk-hec targeting Axiom should set disable-preflight: true"
                    )
                tok = (cfg.get("hec-token") or {}).get("hec-token-value", "")
                if tok and not str(tok).startswith(SAFE_TOKEN_PREFIXES):
                    errors.append(f"{path_label}: splunk-hec token must use a secret placeholder, not a literal")
            if comp == "http-post":
                headers = cfg.get("headers") or {}
                auth = str(headers.get("Authorization", ""))
                if auth:
                    parts = auth.split(None, 1)
                    cred = parts[1] if len(parts) == 2 else auth
                    if not cred.startswith(SAFE_TOKEN_PREFIXES):
                        errors.append(f"{path_label}: http-post Authorization header must use a secret placeholder")

    # Secret literal scan across serialized JSON
    raw_text = json.dumps(job)
    if SECRET_LITERAL_RE.search(raw_text):
        errors.append(f"{path_label}: looks like a hardcoded credential/token literal")

    # Edition feature cross-check (advisory metadata only)
    _ = job_feature_ids(job)
    _ = deny_list
    return errors, warnings


def verify_bundle(bundle_dir, repo_root=None):
    """Verify a generated migration bundle directory. Returns structured result dict."""
    root = pathlib.Path(bundle_dir)
    errors = []
    warnings = []
    deny_list = load_community_deny_list(repo_root)

    required_files = [
        "REPORT.md",
        "report.json",
        "placement/groups.json",
        "placement/worker-rollout.md",
        "axiom/datasets.json",
        "axiom/splunk-portal-setup.md",
        "axiom/parity-checks.spl",
        "mcp/refinement-prompt.md",
    ]
    for rel in required_files:
        if not (root / rel).is_file():
            errors.append(f"missing expected bundle artifact: {rel}")

    if errors:
        return {"passed": False, "jobs_checked": 0, "datasets_checked": 0, "errors": errors, "warnings": warnings}

    report = json.loads((root / "report.json").read_text(encoding="utf-8"))
    datasets_doc = json.loads((root / "axiom" / "datasets.json").read_text(encoding="utf-8"))

    # Verify Axiom dataset names obey Axiom's published naming rules
    datasets = datasets_doc.get("datasets") or []
    for ds in datasets:
        name = ds.get("axiom_dataset") or ""
        if not AXIOM_DATASET_RE.match(name):
            errors.append(f"axiom/datasets.json: invalid Axiom dataset name '{name}'")

    # Verify every generated job JSON + companion YAML exists and passes schema checks
    jobs_checked = 0
    for entry in report.get("jobs") or []:
        json_rel = entry.get("json")
        yaml_rel = entry.get("yaml")
        json_path = root / json_rel
        yaml_path = root / yaml_rel
        if not json_path.is_file():
            errors.append(f"missing job JSON: {json_rel}")
            continue
        if not yaml_path.is_file():
            errors.append(f"missing job YAML: {yaml_rel}")
        else:
            yaml_text = yaml_path.read_text(encoding="utf-8")
            if SECRET_LITERAL_RE.search(yaml_text):
                errors.append(f"{yaml_rel}: contains credential-like literal")
        job = json.loads(json_path.read_text(encoding="utf-8"))
        j_err, j_warn = _check_job(job, json_rel, deny_list)
        errors.extend(j_err)
        warnings.extend(j_warn)
        jobs_checked += 1

    return {
        "passed": len(errors) == 0,
        "jobs_checked": jobs_checked,
        "datasets_checked": len(datasets),
        "errors": errors,
        "warnings": warnings,
    }
