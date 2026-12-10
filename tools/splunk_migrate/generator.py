"""Generate verified LyftData 3.0.2 jobs, workflows, placement plans, and Axiom Portal cutover packs."""
from dataclasses import dataclass
import json
import pathlib
import re

from .model import (
    IndexTimeRule,
    InputItem,
    MigrationPlan,
    _winlog_xpath_from_lists,
    collect_winlog_filter_values,
    normalize_axiom_dataset,
    parse_splunk_duration_secs,
    slugify,
)
from .yaml_emit import dump_yaml

OUTPUT_MODES = ("axiom-ingest", "axiom-hec", "mock-siem")
DEFAULT_AXIOM_EDGE_DOMAIN = "us-east-1.aws.edge.axiom.co"

ACTION_FEATURE_MAP = {
    "script": "action-script",
    "java-script": "action-javascript",
    "infer": "action-infer",
}


@dataclass
class GenerateOptions:
    output_mode: str = "axiom-ingest"
    axiom_edge_domain: str = DEFAULT_AXIOM_EDGE_DOMAIN
    dual_ship_splunk: bool = False
    archive_s3: bool = False
    ocsf: bool = False


def _json_escape_js(text):
    return json.dumps(text, ensure_ascii=False)


def splunk_strftime_to_chrono(fmt):
    """Translate Splunk subsecond strftime tokens (%3N, %6N, %9N, %N, %Q) to Rust chrono tokens."""
    out = re.sub(r"%([369])N", r"%\1f", fmt)
    out = out.replace("%N", "%f").replace("%Q", "%3f")
    return out


def _build_input_block(item: InputItem):
    s = item.raw_settings
    if item.kind in ("monitor", "batch"):
        path = item.target
        if path.endswith("/") or path.endswith("\\"):
            path = path + "*"
        cfg = {
            "path": path,
            "file-path-field": "source",
            "payload-mode": "raw",
            "max-line-size": 65536,
        }
        wl = next((v for k, v in s.items() if k.lower() == "whitelist"), None)
        bl = next((v for k, v in s.items() if k.lower() == "blacklist"), None)
        if wl:
            cfg["include"] = [wl]
        if bl:
            cfg["exclude"] = [bl]
        older = next((v for k, v in s.items() if k.lower() == "ignoreolderthan"), None)
        older_secs = parse_splunk_duration_secs(older)
        if older_secs is not None:
            cfg["ignore-older-than"] = older_secs
        crc = next((v for k, v in s.items() if k.lower() == "initcrclength"), None)
        if crc and str(crc).strip().isdigit():
            cfg["fingerprinting"] = {"checksum": {"fingerprint-bytes": int(crc)}}
        if item.kind == "batch":
            cfg["stop-reading-after"] = True
            cfg["start-at-beginning"] = True
        return {"files": cfg}

    if item.kind == "WinEventLog":
        wl = collect_winlog_filter_values(s, "whitelist")
        bl = collect_winlog_filter_values(s, "blacklist")
        xpath, _, _ = _winlog_xpath_from_lists(wl, bl)
        start_from = (next((v for k, v in s.items() if k.lower() == "start_from"), None) or "newest").strip().lower()
        return {
            "windows-event-log": {
                "channel": item.target,
                "query": xpath,
                "start-at-oldest": start_from == "oldest",
            }
        }

    if item.kind in ("udp", "tcp", "tcp-ssl"):
        scheme = "tls" if item.kind == "tcp-ssl" else item.kind
        target = item.target.strip()
        if ":" in target:
            listen = f"{scheme}://{target}"
        else:
            listen = f"{scheme}://0.0.0.0:{target}"
        cfg = {
            "listen": listen,
            "default-attributes": {
                "sourcetype": item.sourcetype,
                "index": item.axiom_dataset,
            },
        }
        return {"syslog": cfg}

    if item.kind == "journald":
        cfg = {"start-at-oldest": False}
        units = next((v for k, v in s.items() if k.lower() == "units"), None)
        if units:
            cfg["units"] = [u.strip() for u in units.split(",") if u.strip()]
        return {"journald": cfg}

    if item.kind == "script":
        interval_raw = next((v for k, v in s.items() if k.lower() == "interval"), None) or "60"
        cfg = {
            "command": item.target,
            "payload-mode": "raw",
        }
        secs = parse_splunk_duration_secs(interval_raw)
        if secs is not None:
            cfg["trigger"] = {"interval": {"duration": f"{secs}s"}}
        else:
            cfg["trigger"] = {"cron": {"cron": interval_raw.strip()}}
        return {"exec": cfg}

    if item.kind == "http":
        port = next((v for k, v in s.items() if k.lower() == "port"), None) or "8088"
        return {
            "http-server": {
                "address": f"127.0.0.1:{port.strip()}",
                "only-body": True,
                "json": True,
            }
        }

    return None


def _build_actions(item: InputItem, options: GenerateOptions):
    actions = []

    # 1. Ensure Splunk metadata fields (index, sourcetype, host, source) are always stamped
    meta_fields = {
        "index": item.axiom_dataset,
        "sourcetype": item.sourcetype,
    }
    if item.host:
        meta_fields["host"] = item.host
    if item.kind not in ("monitor", "batch"):
        meta_fields["source"] = item.stanza
    actions.append(
        {
            "add": {
                "description": f"Stamp Splunk metadata from {item.scope} [{item.stanza}] for Axiom Portal parity.",
                "output-fields": meta_fields,
                "overwrite": False,
            }
        }
    )

    # 2. Index-time rules (in Splunk-safe order: filter nullQueue -> SEDCMD substitution -> timestamp -> dynamic routing)
    for rule in item.index_time_rules:
        if rule.kind == "nullqueue":
            src_field = rule.params.get("source_key") or "_raw"
            actions.append(
                {
                    "filter": {
                        "description": f"Splunk TRANSFORMS nullQueue ({rule.name}): drop matching noise before Axiom ingest.",
                        "how": {"exclude": {src_field: rule.params["regex"]}},
                    }
                }
            )

    for rule in item.index_time_rules:
        if rule.kind == "sedcmd" and "pattern" in rule.params:
            pat = rule.params["pattern"]
            repl = rule.params["replacement"]
            flags = rule.params.get("flags") or ""
            if "g" in flags:
                rust_pat = f"(?i){pat}" if "i" in flags else pat
                # Convert Splunk \1..\9 capture refs to Rust regex $1..$9 (escaping literal $)
                rust_repl = repl.replace("$", "$$")
                rust_repl = re.sub(r"\\([1-9])", r"$\1", rust_repl)
                actions.append(
                    {
                        "extract": {
                            "description": f"Splunk {rule.name}: declarative regex substitution on _raw before Axiom ingest.",
                            "input-field": "_raw",
                            "pattern": rust_pat,
                            "output-pattern": rust_repl,
                            "output-field": "_raw",
                            "suppress-warnings": True,
                        }
                    }
                )
            else:
                js_flags = "".join(c for c in flags if c in "imsu")
                js_source = (
                    "function transform(event) {\n"
                    "  if (typeof event._raw === 'string') {\n"
                    f"    const re = new RegExp({_json_escape_js(pat)}, {_json_escape_js(js_flags)});\n"
                    f"    event._raw = event._raw.replace(re, {_json_escape_js(repl)});\n"
                    "  }\n"
                    "  return event;\n"
                    "}"
                )
                actions.append(
                    {
                        "java-script": {
                            "description": f"Splunk {rule.name}: single-match substitution on _raw before Axiom ingest.",
                            "merge": "overwrite",
                            "timeout-ms": 200,
                            "memory-limit-bytes": 4194304,
                            "source": js_source,
                        }
                    }
                )

    for rule in item.index_time_rules:
        if rule.kind == "time" and rule.params.get("time_format"):
            prefix = rule.params.get("time_prefix") or ""
            # Extract candidate timestamp substring right after TIME_PREFIX
            extract_pat = f"{prefix}(?P<_splunk_ts_raw>\\S+(?:\\s+[+-]\\d{{4}}|\\s+\\d{{2}}:\\d{{2}}:\\d{{2}}(?:[.,]\\d+)?)?)"
            actions.append(
                {
                    "extract": {
                        "description": f"Extract timestamp substring using Splunk TIME_PREFIX ({prefix or 'start'}).",
                        "input-field": "_raw",
                        "pattern": extract_pat,
                        "suppress-warnings": True,
                    }
                }
            )
            chrono_fmt = splunk_strftime_to_chrono(rule.params["time_format"])
            if "%z" in chrono_fmt:
                # LyftData 3.0.2 `has_timezone_at_end` matches ±HH:MM (with colon).
                # Normalize trailing ±HHMM offsets (e.g. Nginx/Apache CLF `+0200`) to `±HH:MM`
                # and parse with `%:z` so UTC conversion is exact.
                actions.append(
                    {
                        "extract": {
                            "description": "Normalize trailing ±HHMM offset to ±HH:MM for exact UTC offset conversion.",
                            "input-field": "_splunk_ts_raw",
                            "pattern": r"([+-]\d{2})(\d{2})$",
                            "output-pattern": "$1:$2",
                            "output-field": "_splunk_ts_raw",
                            "suppress-warnings": True,
                        }
                    }
                )
                chrono_fmt = chrono_fmt.replace("%z", "%:z")
            actions.append(
                {
                    "time": {
                        "description": f"Parse Splunk TIME_FORMAT ({rule.params['time_format']}) into Axiom _time (UTC).",
                        "input-field": "_splunk_ts_raw",
                        "input-format": chrono_fmt,
                        "output-field": "_time",
                        "output-format": "%Y-%m-%dT%H:%M:%S%.3fZ",
                        "output-timezone": "UTC",
                        "suppress-warnings": True,
                    }
                }
            )
            actions.append(
                {
                    "remove": {
                        "description": "Drop temporary extracted timestamp field.",
                        "fields": ["_splunk_ts_raw"],
                    }
                }
            )

    for rule in item.index_time_rules:
        if rule.kind == "route_index" and not rule.params.get("has_backref"):
            target_ds, _, _ = normalize_axiom_dataset(rule.params["target_index"])
            js_source = (
                "function transform(event) {\n"
                "  if (typeof event._raw === 'string') {\n"
                f"    const re = new RegExp({_json_escape_js(rule.params['regex'])});\n"
                "    if (re.test(event._raw)) {\n"
                f"      event.index = {_json_escape_js(target_ds)};\n"
                "    }\n"
                "  }\n"
                "  return event;\n"
                "}"
            )
            actions.append(
                {
                    "java-script": {
                        "description": f"Splunk TRANSFORMS ({rule.name}): reroute matching events to index={target_ds}.",
                        "merge": "overwrite",
                        "timeout-ms": 200,
                        "memory-limit-bytes": 4194304,
                        "source": js_source,
                    }
                }
            )
        elif rule.kind == "route_sourcetype" and "$" not in (rule.params.get("target_sourcetype") or ""):
            target_st = rule.params["target_sourcetype"]
            js_source = (
                "function transform(event) {\n"
                "  if (typeof event._raw === 'string') {\n"
                f"    const re = new RegExp({_json_escape_js(rule.params['regex'])});\n"
                "    if (re.test(event._raw)) {\n"
                f"      event.sourcetype = {_json_escape_js(target_st)};\n"
                "    }\n"
                "  }\n"
                "  return event;\n"
                "}"
            )
            actions.append(
                {
                    "java-script": {
                        "description": f"Splunk TRANSFORMS ({rule.name}): override sourcetype={target_st}.",
                        "merge": "overwrite",
                        "timeout-ms": 200,
                        "memory-limit-bytes": 4194304,
                        "source": js_source,
                    }
                }
            )

    if options.ocsf and item.security_ocsf_candidate:
        actions.append(
            {
                "add": {
                    "description": "Tag security stream as OCSF candidate for Axiom Portal OCSF->CIM bridge (index=cim_<dataset>).",
                    "output-fields": {
                        "metadata": {"version": "1.8.0"},
                        "_lyftdata_ocsf_target": f"cim_{item.axiom_dataset}",
                    },
                    "overwrite": False,
                }
            }
        )

    return actions


def _build_output(dataset_name, options: GenerateOptions, has_dynamic_index=False):
    if options.output_mode == "mock-siem":
        return {
            "http-post": {
                "url": "http://mock-siem:8080/ingest",
                "headers": {"Content-Type": "application/x-ndjson"},
                "batch": {
                    "mode": "fixed",
                    "fixed-size": 100,
                    "max-bytes": 900000,
                    "timeout": "1s",
                    "wrap-as-json": False,
                },
                "retry": {"count": 3, "pause": "1s"},
            }
        }

    # If events can change `index` mid-stream, Axiom's HEC endpoint resolves `index` per event envelope
    # cleanly without risking mixed datasets inside a single `/v1/datasets/<dataset>/ingest` URL batch.
    if options.output_mode == "axiom-hec" or has_dynamic_index:
        return {
            "splunk-hec": {
                "url": f"https://hec.{options.axiom_edge_domain}/services/collector/event",
                "hec-token": {"hec-token-value": "${secret|axiom/ingest-token}"},
                "index": {"index-field": "index"},
                "host": {"host-field": "host"},
                "source": {"source-field": "source"},
                "sourcetype": {"source-type-field": "sourcetype"},
                "time-field": "_time",
                "remove": False,
                "disable-preflight": True,
                "batch": {
                    "mode": "fixed",
                    "fixed-size": 500,
                    "max-bytes": 900000,
                    "timeout": "1s",
                },
                "retry": {"count": 5, "pause": "2s"},
            }
        }

    return {
        "http-post": {
            "url": f"https://{options.axiom_edge_domain}/v1/datasets/{dataset_name}/ingest",
            "headers": {
                "Content-Type": "application/x-ndjson",
                "Authorization": "Bearer ${secret|axiom/ingest-token}",
            },
            "batch": {
                "mode": "fixed",
                "fixed-size": 500,
                "max-bytes": 900000,
                "timeout": "1s",
                "wrap-as-json": False,
            },
            "retry": {"count": 5, "pause": "2s"},
        }
    }


def job_feature_ids(job):
    """Extract LyftData feature keys used by a generated Job definition."""
    found = set()
    for k in (job.get("input") or {}):
        found.add(f"input-{k}")
    for k in (job.get("output") or {}):
        found.add(f"output-{k}")
    for act in job.get("actions") or []:
        for k in act:
            if k in ACTION_FEATURE_MAP:
                found.add(ACTION_FEATURE_MAP[k])
    return sorted(found)


def edition_requirement(features, deny_list, multi_worker=True):
    """Determine minimum LyftData 3.0 edition for a generated Job or deployment."""
    if "output-splunk-hec" in features or "output-azure" in features:
        return "Standard / 45-Day Enterprise Evaluation (uses output-splunk-hec)"
    if multi_worker:
        return "Growth / 45-Day Enterprise Evaluation (distributed Edge Workers)"
    if set(features) & set(deny_list):
        return "Community+ (single host; uses licensed inputs or scripting)"
    return "Community (anonymous, single host)"


def build_job_spec(item: InputItem, options: GenerateOptions):
    """Build a verified LyftData 3.0.2 standalone Job dictionary for one Splunk input."""
    inp_block = _build_input_block(item)
    if inp_block is None:
        return None
    actions = _build_actions(item, options)
    has_dynamic_index = bool(item.dynamic_target_indexes)
    output = _build_output(item.axiom_dataset, options, has_dynamic_index=has_dynamic_index)
    return {
        "name": item.job_name,
        "description": (
            f"Migrated from Splunk {item.scope} [{item.stanza}] "
            f"(sourcetype={item.sourcetype}, target dataset={item.axiom_dataset})."
        ),
        "input": inp_block,
        "actions": actions,
        "output": output,
    }


def _build_dual_ship_workflow(item: InputItem, options: GenerateOptions):
    """Build a LyftData 3.0.2 dual-ship Workflow manifest (Axiom + legacy Splunk HEC [+ optional S3 Parquet])."""
    wf_name = f"dual-ship-{item.job_name}"[:58]
    ch = lambda suffix: f"channel:{wf_name}-{suffix}"  # noqa: E731
    imports = [
        f"blueprints/{item.job_name}-ingest@1 as ingest",
        "builtins/blueprints/builtin-fanout@2 as cutover_fanout",
        f"blueprints/{item.job_name}-axiom-sink@1 as axiom_sink",
        "blueprints/splunk-legacy-hec-sink@1 as legacy_splunk_sink",
    ]
    fanout_out = {
        "axiom": ch("axiom"),
        "legacy_splunk": ch("legacy-splunk"),
    }
    steps = [
        {"id": "ingest", "uses": "ingest", "out": ch("normalized")},
        {
            "id": "fanout",
            "uses": "cutover_fanout",
            "in": ch("normalized"),
            "out": fanout_out,
            "dispatch": {"mode": "clone"},
        },
        {"id": "axiom", "uses": "axiom_sink", "in": ch("axiom")},
        {"id": "legacy_splunk", "uses": "legacy_splunk_sink", "in": ch("legacy-splunk")},
    ]
    if options.archive_s3:
        imports.append("blueprints/splunk-archive-parquet-sink@1 as archive_sink")
        fanout_out["archive"] = ch("archive")
        steps.append({"id": "archive", "uses": "archive_sink", "in": ch("archive")})

    return {
        "workflow": wf_name,
        "version": 1,
        "display_name": f"Dual-ship cutover: {item.stanza}",
        "summary": (
            f"Parallel cutover Workflow cloning {item.sourcetype} into both Axiom ({item.axiom_dataset}) "
            "and legacy Splunk HEC so dashboards and alerts can be verified before retiring Splunk indexers."
        ),
        "labels": {
            "category": "splunk-migration",
            "splunk_scope": item.scope,
            "axiom_dataset": item.axiom_dataset,
        },
        "imports": imports,
        "steps": steps,
    }


def _render_splunk_portal_setup(plan: MigrationPlan, options: GenerateOptions):
    lines = [
        "# Axiom Portal for Splunk — Cutover & Configuration Guide",
        "",
        "> **Scope note:** This guide targets Axiom's public ingest/HEC endpoints and **Axiom Portal for Splunk**",
        "> (`splunk.portal.axiom.co:443`). It is an independent migration kit shipped in `lyftdata/demo-kit`, not",
        "> an official Axiom or Splunk certification or endorsement. Axiom and Splunk are trademarks of their",
        "> respective owners.",
        "",
        "## 1. Prerequisites",
        "",
        "- **Splunk Search Head:** Splunk Enterprise **9.1.0+** (9.0+ for Standard mode) or **Splunk Cloud Platform (Victoria Experience)**.",
        "- **Network Egress:** Outbound HTTPS (`TCP 443`) from the Splunk Search Head to `splunk.portal.axiom.co`.",
        "- **Axiom API Tokens (least privilege — keep ingest and query separate):**",
        "  1. **Ingest token** (stored in LyftData Secrets Manager as `${secret|axiom/ingest-token}`): ingest-only scope on the datasets below.",
        "  2. **Query token** (configured on the Splunk Search Head): **read-only query permission** on the datasets below (no ingest or management scope).",
        "- **One-Mode-Only Guardrail:** Configure **strictly one** federated provider mode per Splunk deployment. Never register both Standard and Transparent providers against `splunk.portal.axiom.co`.",
        "",
        "## 2. Create Target Axiom Datasets (1:1 with Splunk Indexes)",
        "",
        "| Splunk Index | Axiom Dataset | 1:1 Match? | Security OCSF->CIM (`index=cim_<dataset>`) | Sourcetypes |",
        "| --- | --- | :---: | :---: | --- |",
    ]
    for ds in plan.datasets:
        match = "Yes" if not ds.remapped else "Remapped"
        cim = f"`index=cim_{ds.axiom_dataset}`" if (options.ocsf and ds.ocsf_cim_candidate) else ("Candidate (`--ocsf`)" if ds.ocsf_cim_candidate else "Standard")
        sts = ", ".join(f"`{s}`" for s in ds.sourcetypes) if ds.sourcetypes else "_(indexes.conf only)_"
        lines.append(f"| `{ds.splunk_index}` | `{ds.axiom_dataset}` | {match} | {cim} | {sts} |")

    lines += [
        "",
        "## 3. Register Axiom Portal on the Splunk Search Head (Transparent Mode Recommended)",
        "",
        "1. In Splunk Web: **Settings → Federated search → Add federated provider**.",
        "2. Select **Transparent** mode (required for Splunk Enterprise Security, CSV/automatic lookups, tags, eventtypes, data models, and `tstats` without rewriting `index=` queries).",
        "3. Point the provider endpoint to **`splunk.portal.axiom.co`** on port **`443`** (HTTPS), using your Axiom Org ID and **read-only query API token**.",
        "4. Verify search pushdown from Splunk Search:",
        "",
        "```spl",
    ]
    for ds in plan.datasets[:4]:
        lines.append(f"index={ds.axiom_dataset} earliest=-15m | stats count by sourcetype, host")
    lines += [
        "```",
        "",
        "### Splunk Search Head Guardrails",
        "",
        "- **Keep search-time knowledge objects on your Search Head:** Lookups, tags, eventtypes, `EXTRACT-*`, `REPORT-*`, `EVAL-*`, `FIELDALIAS-*`, and data models stay where they are — Transparent Mode replicates the Search Head's knowledge bundle automatically.",
        "- **Quote dotted Axiom/OCSF field names in SPL:** e.g. `\"service.name\"=frontend` or `\"user.name\"=alice`.",
        "- **Pushdown vs. Search-Head commands:** Filters, projections, `stats`, `timechart`, `chart`, `top`, `rare`, and `tstats` push down natively to Axiom; `rex`, `eval`, `dedup`, and `transaction` run on the Search Head over returned events (keep time ranges and filters tight to respect provider response budgets).",
        "- **Splunk Enterprise Security (OCSF -> CIM):** When security streams are normalized to OCSF in LyftData, Axiom documents that Axiom Portal exposes `index=cim_<dataset>` mapped to Splunk CIM data models for ES correlation searches and ESCU detections.",
        "",
        "## 4. Phased Zero-Risk Cutover Sequence",
        "",
        "1. **Stage in `Run & Trace`:** Import generated Jobs into LyftData and test against sample logs (`job_test_run` — zero destination writes).",
        "2. **Roll out Edge Workers by ServerClass:** Deploy LyftData Edge Workers to one canary host per Placement Group in `placement/groups.json`.",
        "3. **Parallel Dual-Ship (optional `--dual-ship`):** Clone traffic to **both** Axiom and existing Splunk HEC for 48–72 hours; run `axiom/parity-checks.spl` to verify identical counts, sourcetypes, and dashboard panels.",
        "4. **Cut Over & Retire:** Switch Splunk Search Heads to Axiom Portal Transparent Mode, disable legacy Splunk forwarder outputs (`outputs.conf`), and downsize/retire Splunk Indexer + Deployment Server capacity.",
        "",
    ]
    return "\n".join(lines)


def _render_parity_spl(plan: MigrationPlan):
    lines = [
        "// Parity verification queries to run during parallel cutover (Splunk Search Head)",
        "// Compare legacy Splunk index counts vs. Axiom Portal datasets before retiring indexers.",
        "",
    ]
    for ds in plan.datasets:
        lines += [
            f"// --- Dataset: {ds.axiom_dataset} (Splunk index: {ds.splunk_index}) ---",
            f"index={ds.axiom_dataset} earliest=-1h | stats count as events, dc(host) as hosts, values(sourcetype) as sourcetypes",
            f"index={ds.axiom_dataset} earliest=-1h | timechart span=5m count by sourcetype",
            "",
        ]
    return "\n".join(lines)


def _render_mcp_refinement_prompt(plan: MigrationPlan):
    amber_red = [i for i in plan.inputs if i.status in ("amber", "red")]
    lines = [
        "# Agentic Refinement Prompt (LyftData MCP + Run & Trace)",
        "",
        "Use this prompt with **Claude Code** or **Codex** connected to `./kit mcp --write` (or your LyftData server's `lyftdata run mcp --stdio --max-tool-tier write`) to refine the remaining non-trivial rules deterministically before applying to production.",
        "",
        "```text",
        "You are operating LyftData 3.0 over MCP. Never write to production destinations during refinement.",
        "For each migration item below:",
        "1. Read the generated Job YAML under jobs/<job_name>.yaml and inspect the Amber/Red notes.",
        "2. Run a transient `job_test_run` (Run & Trace; outputs suppressed) against representative sample logs.",
        "3. Verify `_time`, `host`, `source`, `sourcetype`, `index`, nullQueue drops, SEDCMD substitutions, and multiline boundaries produce 0 warnings.",
        "4. Present the exact YAML diff and `Plan` before asking a human to `Apply`.",
        "",
        "Items requiring refinement / review:",
    ]
    if not amber_red:
        lines.append("- None! All enabled Splunk inputs translated cleanly (Green). Run `job_test_run` on each Job to verify against live sample logs.")
    else:
        for idx, item in enumerate(amber_red, 1):
            lines.append(f"{idx}. [{item.status.upper()}] {item.scope} [{item.stanza}] -> jobs/{item.job_name}.yaml")
            for note in item.notes:
                lines.append(f"   - {note}")
    lines += [
        "```",
        "",
    ]
    return "\n".join(lines)


def _render_worker_rollout(plan: MigrationPlan):
    lines = [
        "# Edge Worker Placement & Rollout Plan (from `serverclass.conf`)",
        "",
        "Each Splunk Deployment Server `serverClass` maps to a LyftData **Placement Group** (`placement/groups.json`).",
        "Instead of managing Universal Forwarders with `serverclass.conf` + `deployment-apps/`, enroll native Rust",
        "`lyftdata-worker` agents on each host class and assign the generated Jobs/Workflows to the matching group.",
        "",
    ]
    if not plan.serverclasses:
        lines.append("_No `serverclass.conf` stanzas were found in the snapshot; Jobs default to app-scoped Placement Groups._\n")
    for sc in plan.serverclasses:
        lines += [
            f"## `{sc.group_name}` (Splunk `serverClass:{sc.name}`)",
            "",
            f"- **Host whitelist:** {', '.join(f'`{w}`' for w in sc.whitelists) or '_(none)_'}",
            f"- **Host blacklist:** {', '.join(f'`{b}`' for b in sc.blacklists) or '_(none)_'}",
            f"- **Machine types:** {', '.join(f'`{m}`' for m in sc.machine_types) or '_(any)_'}",
            f"- **Assigned Splunk apps:** {', '.join(f'`{a}`' for a in sc.apps) or '_(none)_'}",
            "",
        ]
    return "\n".join(lines)


def render_markdown_report(plan: MigrationPlan, options: GenerateOptions, job_audit=None):
    counts = plan.counts()
    lines = [
        "# Splunk → LyftData → Axiom → Axiom Portal for Splunk — Migration Readiness Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Splunk `.conf` files analysed | {len(plan.files_read)} |",
        f"| Deployment Server `serverClass` groups → LyftData Placement Groups | {counts['serverclasses']} |",
        f"| Enabled forwarder inputs analysed | {counts['total_enabled']} |",
        f"| **Green** — auto-translated to LyftData 3.0.2 DSL | **{counts['green']}** |",
        f"| **Amber** — draft generated, verify via MCP + `Run & Trace` | **{counts['amber']}** |",
        f"| **Red** — no native 1:1 input (replacement / phased path noted) | **{counts['red']}** |",
        f"| Disabled inputs skipped | {counts['disabled']} |",
        f"| Target Axiom datasets (1:1 Splunk `index=` mapping) | {counts['datasets']} |",
        f"| Search-time knowledge objects retained on Splunk Search Head | {counts['search_time_retained']} |",
        "",
        f"- **Output mode:** `{options.output_mode}` (`{options.axiom_edge_domain}`)",
        f"- **Dual-ship cutover workflows:** `{'enabled' if options.dual_ship_splunk else 'off'}`",
        f"- **OCSF → CIM Security tagging:** `{'enabled' if options.ocsf else 'off'}`",
        "",
    ]

    if plan.outputs:
        lines += [
            "## Legacy Splunk Indexer Targets Replaced (`outputs.conf`)",
            "",
            "| Output Group | Default? | Legacy S2S Indexers | `useACK` | `compressed` |",
            "| --- | :---: | --- | :---: | :---: |",
        ]
        for out in plan.outputs:
            servers = ", ".join(f"`{s}`" for s in out.servers) or "_(none)_"
            lines.append(
                f"| `{out.group_name}` | {'yes' if out.is_default else 'no'} | {servers} | "
                f"{'yes' if out.use_ack else 'no'} | {'yes' if out.compressed else 'no'} |"
            )
        lines.append("")

    if plan.serverclasses:
        lines += [
            "## Deployment Server Mapping (`serverclass.conf` → Placement Groups)",
            "",
            "| Splunk ServerClass | LyftData Placement Group | Whitelist | Blacklist | Machine Types | Apps |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for sc in plan.serverclasses:
            lines.append(
                f"| `{sc.name}` | `{sc.group_name}` | "
                f"{', '.join(f'`{x}`' for x in sc.whitelists) or '-'} | "
                f"{', '.join(f'`{x}`' for x in sc.blacklists) or '-'} | "
                f"{', '.join(f'`{x}`' for x in sc.machine_types) or '-'} | "
                f"{', '.join(f'`{x}`' for x in sc.apps) or '-'} |"
            )
        lines.append("")

    lines += [
        "## Forwarder Inputs & Index-Time Translations (`inputs.conf` + `props.conf` + `transforms.conf`)",
        "",
        "| Status | Scope | Stanza | Sourcetype | Target Dataset | Placement Group(s) | Generated Job | Edition Fit |",
        "| :---: | --- | --- | --- | --- | --- | --- | --- |",
    ]
    audit_by_job = {a["job_name"]: a for a in (job_audit or [])}
    for inp in plan.inputs:
        badge = {"green": "GREEN", "amber": "AMBER", "red": "RED"}[inp.status]
        groups = ", ".join(f"`{g}`" for g in inp.placement_groups)
        job_cell = f"`jobs/{inp.job_name}.yaml`" if inp.status != "red" else "_(manual / phased)_"
        ed = audit_by_job.get(inp.job_name, {}).get("edition", "-")
        lines.append(
            f"| **{badge}** | `{inp.scope}` | `{inp.stanza}` | `{inp.sourcetype}` | "
            f"`{inp.axiom_dataset}` | {groups} | {job_cell} | {ed} |"
        )
    lines.append("")

    lines += ["### Detailed Index-Time Rules & Action Notes", ""]
    for inp in plan.inputs:
        if not inp.index_time_rules and not inp.notes:
            continue
        lines.append(f"- **`{inp.scope}` `{inp.stanza}` (`{inp.status.upper()}`):**")
        rule_details = set()
        for rule in inp.index_time_rules:
            rule_details.add(rule.detail)
            lines.append(f"  - [{rule.status.upper()}] `{rule.kind}` (`{rule.name}`): {rule.detail}")
        for note in inp.notes:
            if note not in rule_details:
                lines.append(f"  - Note: {note}")
    lines.append("")

    if plan.search_time_objects:
        lines += [
            "## Search-Time Knowledge Objects (Keep on Splunk Search Head)",
            "",
            "Under **Axiom Portal for Splunk (Transparent Mode)**, Splunk automatically replicates the Search Head's",
            "knowledge bundle. These `props.conf` objects **do not need rewriting** in LyftData:",
            "",
            "| Sourcetype | Setting | Value | Source |",
            "| --- | --- | --- | --- |",
        ]
        for obj in plan.search_time_objects:
            val_preview = obj.value if len(obj.value) <= 80 else obj.value[:77] + "..."
            lines.append(f"| `{obj.sourcetype}` | `{obj.key}` | `{val_preview}` | `{obj.source_file}` |")
        lines.append("")

    lines += [
        "## Honest 3.0.2 Boundaries & Next Steps",
        "",
        "- **File inputs (`files`):** Generated YAML raises `max-line-size` to `65536` (default is `1024`). Multiline logs (`SHOULD_LINEMERGE = true`) are flagged **AMBER** for MCP + `Run & Trace` verification.",
        "- **Splunk S2S (`splunktcp://9997`):** Not a native LyftData 3.0 input. Replace UFs directly with LyftData Edge Workers per Placement Group, or route through a temporary Heavy Forwarder HEC bridge into LyftData `http-server`.",
        "- **Axiom output & edition fit:** `axiom-ingest` (`http-post` to `/v1/datasets/<dataset>/ingest`) runs on every LyftData edition (distributed Edge Workers start at Growth / 45-Day Enterprise Evaluation). `axiom-hec` (`splunk-hec` with `disable-preflight: true`) requires Standard or the free 45-Day Enterprise Evaluation.",
        "- **Next step:** Run `./kit splunk-migrate verify <bundle-dir>` to validate all generated DSL files offline, then use `mcp/refinement-prompt.md` with `./kit mcp --write` to prove Amber rules in `Run & Trace`.",
        "",
    ]
    return "\n".join(lines)


def generate_bundle(plan: MigrationPlan, out_dir, options: GenerateOptions | None = None):
    """Write the full migration bundle to `out_dir` and return a machine-readable manifest."""
    opts = options or GenerateOptions()
    if opts.output_mode not in OUTPUT_MODES:
        raise ValueError(f"Unsupported output_mode: {opts.output_mode} (choose from {OUTPUT_MODES})")

    out = pathlib.Path(out_dir)
    for sub in ("jobs", "workflows", "placement", "axiom", "mcp"):
        (out / sub).mkdir(parents=True, exist_ok=True)

    job_audit = []
    workflows_written = []

    for item in plan.inputs:
        if item.status == "red":
            continue
        job = build_job_spec(item, opts)
        if job is None:
            continue
        features = job_feature_ids(job)
        deny_hits = sorted(set(features) & plan.community_deny_list)
        multi_worker = bool(plan.serverclasses)
        edition = edition_requirement(features, plan.community_deny_list, multi_worker=multi_worker)
        header = [
            f"Generated by lyftdata/demo-kit splunk-migrate (output-mode={opts.output_mode})",
            f"Source: {item.scope} [{item.stanza}] ({', '.join(item.sources)})",
            f"Placement Group(s): {', '.join(item.placement_groups)}",
            f"Readiness: {item.status.upper()} | Edition fit: {edition}",
        ]
        for note in item.notes:
            header.append(f"Review note: {note}")

        yaml_path = out / "jobs" / f"{item.job_name}.yaml"
        json_path = out / "jobs" / f"{item.job_name}.json"
        yaml_path.write_text(dump_yaml(job, header_comments=header), encoding="utf-8")
        json_path.write_text(json.dumps(job, indent=2) + "\n", encoding="utf-8")

        job_audit.append(
            {
                "job_name": item.job_name,
                "yaml": f"jobs/{item.job_name}.yaml",
                "json": f"jobs/{item.job_name}.json",
                "status": item.status,
                "scope": item.scope,
                "stanza": item.stanza,
                "axiom_dataset": item.axiom_dataset,
                "placement_groups": item.placement_groups,
                "features": features,
                "community_deny_list_hits": deny_hits,
                "edition": edition,
                "has_dynamic_index": bool(item.dynamic_target_indexes),
            }
        )

        if opts.dual_ship_splunk:
            wf = _build_dual_ship_workflow(item, opts)
            wf_file = f"workflows/{wf['workflow']}.yaml"
            (out / wf_file).write_text(
                dump_yaml(
                    wf,
                    header_comments=[
                        f"Dual-ship cutover workflow for {item.scope} [{item.stanza}]",
                        "Clones normalized events to Axiom and legacy Splunk HEC in parallel.",
                    ],
                ),
                encoding="utf-8",
            )
            workflows_written.append(wf_file)

    # Placement groups JSON + rollout guide
    groups_payload = {
        "schema": "lyftdata-splunk-placement-groups/v1",
        "groups": [
            {
                "name": sc.group_name,
                "kind": "static",
                "members": [],
                "desired_replicas_default": 1,
                "splunk_serverclass": sc.name,
                "host_whitelists": sc.whitelists,
                "host_blacklists": sc.blacklists,
                "machine_types": sc.machine_types,
                "apps": sc.apps,
            }
            for sc in plan.serverclasses
        ],
    }
    (out / "placement" / "groups.json").write_text(json.dumps(groups_payload, indent=2) + "\n", encoding="utf-8")
    (out / "placement" / "worker-rollout.md").write_text(_render_worker_rollout(plan), encoding="utf-8")

    # Axiom cutover pack
    datasets_payload = {
        "schema": "lyftdata-axiom-datasets/v1",
        "axiom_edge_domain": opts.axiom_edge_domain,
        "portal_endpoint": "https://splunk.portal.axiom.co",
        "recommended_portal_mode": "transparent",
        "datasets": [
            {
                "splunk_index": ds.splunk_index,
                "axiom_dataset": ds.axiom_dataset,
                "remapped": ds.remapped,
                "remap_reason": ds.remap_reason,
                "sourcetypes": ds.sourcetypes,
                "ocsf_cim_virtual_index": f"cim_{ds.axiom_dataset}" if (opts.ocsf and ds.ocsf_cim_candidate) else None,
                "retention_days_hint": ds.retention_days,
            }
            for ds in plan.datasets
        ],
    }
    (out / "axiom" / "datasets.json").write_text(json.dumps(datasets_payload, indent=2) + "\n", encoding="utf-8")
    (out / "axiom" / "splunk-portal-setup.md").write_text(_render_splunk_portal_setup(plan, opts), encoding="utf-8")
    (out / "axiom" / "parity-checks.spl").write_text(_render_parity_spl(plan), encoding="utf-8")

    # MCP refinement prompt
    (out / "mcp" / "refinement-prompt.md").write_text(_render_mcp_refinement_prompt(plan), encoding="utf-8")

    # Report (Markdown + JSON)
    report_md = render_markdown_report(plan, opts, job_audit=job_audit)
    (out / "REPORT.md").write_text(report_md, encoding="utf-8")

    manifest = {
        "schema": "lyftdata-splunk-migration-bundle/v1",
        "output_mode": opts.output_mode,
        "axiom_edge_domain": opts.axiom_edge_domain,
        "dual_ship_splunk": opts.dual_ship_splunk,
        "archive_s3": opts.archive_s3,
        "ocsf": opts.ocsf,
        "counts": plan.counts(),
        "files_read": plan.files_read,
        "jobs": job_audit,
        "workflows": workflows_written,
        "datasets": datasets_payload["datasets"],
        "red_items": [
            {
                "scope": i.scope,
                "stanza": i.stanza,
                "kind": i.kind,
                "notes": i.notes,
            }
            for i in plan.inputs
            if i.status == "red"
        ],
    }
    (out / "report.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
