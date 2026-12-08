"""Domain model and readiness analyser for Splunk -> LyftData -> Axiom migrations."""
from dataclasses import dataclass, field
import json
import pathlib
import re

from .conf_parser import MergedStanza, SplunkConfigBundle

AXIOM_DATASET_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,78}[A-Za-z0-9])?$")

SEARCH_TIME_PREFIXES = (
    "extract-",
    "report-",
    "lookup-",
    "eval-",
    "fieldalias-",
)
SEARCH_TIME_KEYS = {
    "kv_mode",
    "auto_kv_json",
    "pulldown_type",
    "category",
    "description",
    "max_days_ago",
    "max_days_hence",
}

SECURITY_SOURCETYPE_HINTS = (
    "pan:",
    "wineventlog:security",
    "cisco:asa",
    "cisco:ios",
    "fortinet",
    "fgt_",
    "checkpoint",
    "suricata",
    "zeek",
    "aws:cloudtrail",
    "o365:",
    "okta:",
    "crowdstrike",
    "sysmon",
)

IGNORED_INPUT_STANZAS = {"default", "http", "splunktcp", "splunktcp-ssl"}


def slugify(text):
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "default"


def normalize_axiom_dataset(splunk_index):
    """Map a Splunk index name to a valid Axiom dataset name (preserving 1:1 when valid)."""
    raw = (splunk_index or "main").strip()
    if AXIOM_DATASET_RE.match(raw):
        return raw, False, None
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("._-")
    if not cleaned:
        cleaned = "main"
    cleaned = cleaned[:80].rstrip("._-") or "main"
    reason = (
        f"Splunk index '{raw}' violates Axiom dataset naming rules (1-80 chars, "
        f"alphanumeric plus . _ -, cannot start or end with punctuation); mapped to '{cleaned}'."
    )
    return cleaned, True, reason


def parse_splunk_duration_secs(raw):
    """Convert Splunk durations like '7d', '24h', '30m', '300' into integer seconds."""
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    m = re.match(r"^(\d+)\s*([smhdw])$", text)
    if not m:
        return None
    n = int(m.group(1))
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    return n * mult


def parse_sedcmd(expr):
    """Parse a Splunk SEDCMD expression like s/pattern/replacement/g."""
    text = expr.strip()
    if len(text) < 4 or not text.startswith("s"):
        return None
    delim = text[1]
    parts = []
    buf = []
    escaped = False
    for ch in text[2:]:
        if escaped:
            buf.append("\\" + ch if ch != delim else ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == delim:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    if len(parts) < 2:
        return None
    pattern = parts[0]
    replacement = parts[1]
    flags = parts[2] if len(parts) >= 3 else ""
    return {"pattern": pattern, "replacement": replacement, "flags": flags}


def is_security_sourcetype(sourcetype):
    low = (sourcetype or "").lower()
    return any(hint in low for hint in SECURITY_SOURCETYPE_HINTS)


@dataclass
class ServerClassSpec:
    name: str
    group_name: str
    whitelists: list[str] = field(default_factory=list)
    blacklists: list[str] = field(default_factory=list)
    machine_types: list[str] = field(default_factory=list)
    apps: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass
class OutputTargetSpec:
    group_name: str
    servers: list[str] = field(default_factory=list)
    use_ack: bool = False
    compressed: bool = False
    is_default: bool = False
    sources: list[str] = field(default_factory=list)


@dataclass
class IndexTimeRule:
    kind: str  # time, nullqueue, route_index, route_sourcetype, route_host, sedcmd, multiline, other
    name: str
    status: str  # green, amber
    detail: str
    params: dict = field(default_factory=dict)
    source_file: str = ""


@dataclass
class SearchTimeObject:
    key: str
    value: str
    sourcetype: str
    source_file: str


@dataclass
class InputItem:
    stanza: str
    scope: str
    kind: str
    target: str
    disabled: bool
    index: str
    axiom_dataset: str
    sourcetype: str
    host: str | None
    serverclasses: list[str]
    placement_groups: list[str]
    status: str  # green, amber, red
    job_name: str
    notes: list[str] = field(default_factory=list)
    index_time_rules: list[IndexTimeRule] = field(default_factory=list)
    search_time_objects: list[SearchTimeObject] = field(default_factory=list)
    dynamic_target_indexes: list[str] = field(default_factory=list)
    security_ocsf_candidate: bool = False
    raw_settings: dict[str, str] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)


@dataclass
class DatasetPlan:
    splunk_index: str
    axiom_dataset: str
    remapped: bool
    remap_reason: str | None
    sourcetypes: list[str] = field(default_factory=list)
    ocsf_cim_candidate: bool = False
    retention_days: int | None = None
    from_indexes_conf: bool = False


@dataclass
class MigrationPlan:
    etc_root: str
    files_read: list[str]
    serverclasses: list[ServerClassSpec]
    outputs: list[OutputTargetSpec]
    inputs: list[InputItem]
    disabled_inputs: list[InputItem]
    datasets: list[DatasetPlan]
    search_time_objects: list[SearchTimeObject]
    community_deny_list: set[str] = field(default_factory=set)

    def counts(self):
        return {
            "green": sum(1 for i in self.inputs if i.status == "green"),
            "amber": sum(1 for i in self.inputs if i.status == "amber"),
            "red": sum(1 for i in self.inputs if i.status == "red"),
            "disabled": len(self.disabled_inputs),
            "total_enabled": len(self.inputs),
            "serverclasses": len(self.serverclasses),
            "datasets": len(self.datasets),
            "search_time_retained": len(self.search_time_objects),
        }


def load_community_deny_list(repo_root=None):
    """Load policy/community-deny-list.json if present in the demo-kit repo."""
    candidates = []
    if repo_root:
        candidates.append(pathlib.Path(repo_root) / "policy" / "community-deny-list.json")
    candidates.append(pathlib.Path(__file__).resolve().parents[2] / "policy" / "community-deny-list.json")
    for candidate in candidates:
        if candidate.is_file():
            data = json.loads(candidate.read_text(encoding="utf-8"))
            return set(data.get("feature_ids") or [])
    return set()


def _parse_serverclasses(bundle: SplunkConfigBundle):
    classes: dict[str, ServerClassSpec] = {}
    app_to_classes: dict[str, list[str]] = {}

    for stanza_name, stanza in bundle.serverclass.items():
        if not stanza_name.startswith("serverClass:"):
            continue
        rest = stanza_name[len("serverClass:"):]
        if ":app:" in rest:
            cls_name, app_name = rest.split(":app:", 1)
            spec = classes.setdefault(
                cls_name,
                ServerClassSpec(name=cls_name, group_name=f"splunk-{slugify(cls_name)}"),
            )
            if app_name not in spec.apps:
                spec.apps.append(app_name)
            app_to_classes.setdefault(app_name, [])
            if cls_name not in app_to_classes[app_name]:
                app_to_classes[app_name].append(cls_name)
            for src in stanza.sources:
                if src not in spec.sources:
                    spec.sources.append(src)
        else:
            cls_name = rest
            spec = classes.setdefault(
                cls_name,
                ServerClassSpec(name=cls_name, group_name=f"splunk-{slugify(cls_name)}"),
            )
            spec.whitelists = [sv.value for _, sv in stanza.items_by_prefix("whitelist.")]
            spec.blacklists = [sv.value for _, sv in stanza.items_by_prefix("blacklist.")]
            mt = stanza.get("machineTypesFilter")
            if mt:
                spec.machine_types = [p.strip() for p in mt.split(",") if p.strip()]
            for src in stanza.sources:
                if src not in spec.sources:
                    spec.sources.append(src)

    ordered = [classes[k] for k in sorted(classes)]
    return ordered, app_to_classes


def _parse_outputs(bundle: SplunkConfigBundle):
    default_groups = set()
    tcpout = bundle.outputs.get("tcpout")
    if tcpout and tcpout.get("defaultGroup"):
        default_groups = {g.strip() for g in tcpout.get("defaultGroup").split(",") if g.strip()}
    targets = []
    for name, stanza in sorted(bundle.outputs.items()):
        if not name.startswith("tcpout:"):
            continue
        group_name = name[len("tcpout:"):]
        servers_raw = stanza.get("server") or ""
        servers = [s.strip() for s in servers_raw.split(",") if s.strip()]
        targets.append(
            OutputTargetSpec(
                group_name=group_name,
                servers=servers,
                use_ack=stanza.get_bool("useACK", False),
                compressed=stanza.get_bool("compressed", False),
                is_default=group_name in default_groups,
                sources=list(stanza.sources),
            )
        )
    return targets


def _classify_input_stanza(stanza_name):
    if "://" in stanza_name:
        scheme, target = stanza_name.split("://", 1)
        scheme_low = scheme.strip().lower()
        mapping = {
            "monitor": "monitor",
            "batch": "batch",
            "wineventlog": "WinEventLog",
            "udp": "udp",
            "tcp": "tcp",
            "tcp-ssl": "tcp-ssl",
            "journald": "journald",
            "script": "script",
            "http": "http",
            "splunktcp": "splunktcp",
            "splunktcp-ssl": "splunktcp",
            "perfmon": "perfmon",
            "winregmon": "WinRegMon",
            "fschange": "fschange",
        }
        return mapping.get(scheme_low, scheme_low), target
    if ":" in stanza_name:
        scheme, target = stanza_name.split(":", 1)
        scheme_low = scheme.strip().lower()
        if scheme_low in ("udp", "tcp", "tcp-ssl", "splunktcp", "splunktcp-ssl"):
            return ("splunktcp" if "splunktcp" in scheme_low else scheme_low), target
    return "other", stanza_name


def _analyze_props_and_transforms(bundle: SplunkConfigBundle, sourcetype, scope, source_target=None, host=None):
    index_rules: list[IndexTimeRule] = []
    search_objs: list[SearchTimeObject] = []
    dynamic_indexes: list[str] = []

    props = bundle.resolve_props(sourcetype, scope, source_target=source_target, host=host)
    if props is None:
        return index_rules, search_objs, dynamic_indexes

    src_hint = props.sources[-1] if props.sources else "props.conf"

    # 1. Multiline / line breaking
    should_linemerge = props.get_bool("SHOULD_LINEMERGE", False)
    break_before = props.get("BREAK_ONLY_BEFORE")
    line_breaker = props.get("LINE_BREAKER")
    if should_linemerge or break_before or (line_breaker and line_breaker not in (r"([\r\n]+)", r"(\r?\n)")):
        index_rules.append(
            IndexTimeRule(
                kind="multiline",
                name="line-breaking",
                status="amber",
                detail=(
                    f"SHOULD_LINEMERGE={props.get('SHOULD_LINEMERGE', 'unset')}, "
                    f"BREAK_ONLY_BEFORE={break_before or 'unset'}, "
                    f"LINE_BREAKER={line_breaker or 'unset'}. LyftData `files` reads line-by-line; "
                    "add/verify multiline grouping via `expand` or JavaScript + Run & Trace via MCP."
                ),
                params={
                    "should_linemerge": should_linemerge,
                    "break_only_before": break_before,
                    "line_breaker": line_breaker,
                    "max_events": props.get("MAX_EVENTS"),
                },
                source_file=src_hint,
            )
        )

    # 2. Timestamp extraction
    time_format = props.get("TIME_FORMAT")
    time_prefix = props.get("TIME_PREFIX")
    if time_format or time_prefix:
        index_rules.append(
            IndexTimeRule(
                kind="time",
                name="timestamp-parse",
                status="green" if time_format else "amber",
                detail=(
                    f"TIME_PREFIX={time_prefix or '(start)'}, TIME_FORMAT={time_format or '(auto)'} "
                    "-> LyftData `extract` + `time` actions targeting `_time` (RFC 3339 UTC)."
                ),
                params={
                    "time_prefix": time_prefix,
                    "time_format": time_format,
                    "max_lookahead": props.get("MAX_TIMESTAMP_LOOKAHEAD"),
                },
                source_file=src_hint,
            )
        )

    # 3. SEDCMD masking / substitution
    for key, sv in props.items_by_prefix("SEDCMD-"):
        parsed_sed = parse_sedcmd(sv.value)
        if parsed_sed:
            is_global = "g" in (parsed_sed.get("flags") or "")
            mechanism = (
                "declarative LyftData `extract` substitution on `_raw` (native Rust; works on every edition)"
                if is_global
                else "LyftData `java-script` single-match replace on `_raw` (requires Community+ or higher)"
            )
            index_rules.append(
                IndexTimeRule(
                    kind="sedcmd",
                    name=key,
                    status="green",
                    detail=f"{key} (`{sv.value}`) -> {mechanism}.",
                    params=parsed_sed,
                    source_file=sv.source_file,
                )
            )
        else:
            index_rules.append(
                IndexTimeRule(
                    kind="sedcmd",
                    name=key,
                    status="amber",
                    detail=f"Could not statically parse {key} (`{sv.value}`); refine via MCP + Run & Trace.",
                    params={"raw": sv.value},
                    source_file=sv.source_file,
                )
            )

    # 4. Index-time TRANSFORMS-*
    for key, sv in props.items_by_prefix("TRANSFORMS-"):
        for tname in [p.strip() for p in sv.value.split(",") if p.strip()]:
            tstanza = bundle.resolve_transform(tname, scope)
            if tstanza is None:
                index_rules.append(
                    IndexTimeRule(
                        kind="other",
                        name=f"{key}:{tname}",
                        status="amber",
                        detail=f"Transform `{tname}` referenced by `{key}` not found in transforms.conf.",
                        params={"transform": tname},
                        source_file=sv.source_file,
                    )
                )
                continue
            regex = tstanza.get("REGEX") or ".*"
            dest_key = (tstanza.get("DEST_KEY") or "").strip()
            fmt = (tstanza.get("FORMAT") or "").strip()
            tsrc = tstanza.sources[-1] if tstanza.sources else sv.source_file
            if dest_key.lower() == "queue" and fmt.lower() == "nullqueue":
                index_rules.append(
                    IndexTimeRule(
                        kind="nullqueue",
                        name=tname,
                        status="green",
                        detail=(
                            f"Drop matching `{regex}` (`nullQueue`) -> declarative LyftData `filter` "
                            "with `how.exclude` on `_raw` (optionally archive 100% to S3/GCS Parquet first)."
                        ),
                        params={"regex": regex, "source_key": tstanza.get("SOURCE_KEY", "_raw")},
                        source_file=tsrc,
                    )
                )
            elif dest_key.lower() == "_metadata:index":
                has_backref = "$" in fmt
                if not has_backref and fmt:
                    dynamic_indexes.append(fmt)
                index_rules.append(
                    IndexTimeRule(
                        kind="route_index",
                        name=tname,
                        status="amber" if has_backref else "green",
                        detail=(
                            f"Dynamic index override when `{regex}` matches -> `index={fmt}` "
                            "(sets `index` field on event; routes cleanly via Axiom HEC or conditional Workflow)."
                        ),
                        params={"regex": regex, "target_index": fmt, "has_backref": has_backref},
                        source_file=tsrc,
                    )
                )
            elif dest_key.lower() == "_metadata:sourcetype":
                index_rules.append(
                    IndexTimeRule(
                        kind="route_sourcetype",
                        name=tname,
                        status="amber" if "$" in fmt else "green",
                        detail=f"Dynamic sourcetype override when `{regex}` matches -> `sourcetype={fmt}`.",
                        params={"regex": regex, "target_sourcetype": fmt},
                        source_file=tsrc,
                    )
                )
            elif dest_key.lower() == "_metadata:host":
                index_rules.append(
                    IndexTimeRule(
                        kind="route_host",
                        name=tname,
                        status="amber",
                        detail=f"Dynamic host override (`{regex}` -> `{fmt}`); verify via MCP + Run & Trace.",
                        params={"regex": regex, "target_host": fmt},
                        source_file=tsrc,
                    )
                )
            else:
                index_rules.append(
                    IndexTimeRule(
                        kind="other",
                        name=tname,
                        status="amber",
                        detail=f"Custom index-time transform `{tname}` (DEST_KEY={dest_key or 'unset'}, FORMAT={fmt or 'unset'}).",
                        params={"regex": regex, "dest_key": dest_key, "format": fmt},
                        source_file=tsrc,
                    )
                )

    # 5. Search-time knowledge objects (retained on Search Head!)
    for key, sv in sorted(props.settings.items()):
        low = key.lower()
        if any(low.startswith(pref) for pref in SEARCH_TIME_PREFIXES) or low in ("kv_mode", "auto_kv_json"):
            search_objs.append(
                SearchTimeObject(
                    key=key,
                    value=sv.value,
                    sourcetype=sourcetype,
                    source_file=sv.source_file,
                )
            )

    return index_rules, search_objs, dynamic_indexes


def collect_winlog_filter_values(settings, prefix):
    """Collect Splunk WinEventLog whitelist/whitelist1..9 or blacklist/blacklist1..9 values."""
    found = []
    for k, v in sorted(settings.items(), key=lambda pair: pair[0].lower()):
        low = k.lower()
        if low == prefix or (low.startswith(prefix) and low[len(prefix):].isdigit()):
            val = str(v).strip()
            if val:
                found.append(val)
    return ",".join(found) if found else None


def _winlog_xpath_from_lists(whitelist, blacklist):
    """Build a Windows Event Log XPath query from simple numeric Splunk whitelist/blacklist."""
    if not whitelist and not blacklist:
        return "*", False, None

    def parse_ids(raw):
        parts = [p.strip() for p in re.split(r"[\s,]+", raw.strip()) if p.strip()]
        ids = []
        for part in parts:
            if re.match(r"^\d+$", part):
                ids.append(("eq", int(part)))
            elif re.match(r"^(\d+)-(\d+)$", part):
                a, b = part.split("-", 1)
                ids.append(("range", (int(a), int(b))))
            else:
                return None  # complex key=regex whitelist/blacklist
        return ids

    clauses = []
    if whitelist:
        wl = parse_ids(whitelist)
        if wl is None:
            return "*", True, f"Complex WinEventLog whitelist (`{whitelist}`) needs XPath/filter refinement via MCP."
        parts = [f"EventID={v}" if kind == "eq" else f"(EventID>={v[0]} and EventID<={v[1]})" for kind, v in wl]
        clauses.append("(" + " or ".join(parts) + ")")
    if blacklist:
        bl = parse_ids(blacklist)
        if bl is None:
            return "*", True, f"Complex WinEventLog blacklist (`{blacklist}`) needs XPath/filter refinement via MCP."
        parts = [f"EventID!={v}" if kind == "eq" else f"(EventID<{v[0]} or EventID>{v[1]})" for kind, v in bl]
        clauses.append("(" + " and ".join(parts) + ")")

    return f"*[System[{' and '.join(clauses)}]]", False, None


def analyze_bundle(bundle: SplunkConfigBundle, repo_root=None) -> MigrationPlan:
    """Turn a resolved SplunkConfigBundle into a complete MigrationPlan."""
    serverclasses, app_to_classes = _parse_serverclasses(bundle)
    outputs = _parse_outputs(bundle)
    deny_list = load_community_deny_list(repo_root)

    enabled_inputs: list[InputItem] = []
    disabled_inputs: list[InputItem] = []
    all_search_objs: list[SearchTimeObject] = []
    seen_search_keys: set[tuple[str, str, str]] = set()
    used_job_names: set[str] = set()

    def unique_job_name(base):
        candidate = slugify(base)[:58]
        if candidate not in used_job_names:
            used_job_names.add(candidate)
            return candidate
        n = 2
        while f"{candidate}-{n}" in used_job_names:
            n += 1
        final = f"{candidate}-{n}"
        used_job_names.add(final)
        return final

    for scope in sorted(bundle.inputs_by_scope):
        stanzas = bundle.inputs_by_scope[scope]
        default_stanza = stanzas.get("default")
        default_index = (default_stanza.get("index") if default_stanza else None) or "main"
        default_host = default_stanza.get("host") if default_stanza else None

        app_name = scope.split(":", 1)[1] if ":" in scope else scope
        matched_classes = app_to_classes.get(app_name, []) if scope.startswith("deployment-app:") else []
        placement_groups = [f"splunk-{slugify(c)}" for c in matched_classes] or [f"splunk-{slugify(app_name)}"]

        for stanza_name, stanza in sorted(stanzas.items()):
            if stanza_name.lower() in IGNORED_INPUT_STANZAS:
                continue
            kind, target = _classify_input_stanza(stanza_name)
            disabled = stanza.get_bool("disabled", False)
            index = (stanza.get("index") or default_index).strip()
            axiom_dataset, _, _ = normalize_axiom_dataset(index)
            sourcetype = (stanza.get("sourcetype") or f"splunk:{kind}").strip()
            host = stanza.get("host") or default_host

            notes = []
            status = "green"

            if kind in ("splunktcp",):
                status = "red"
                notes.append(
                    "LyftData 3.0 does not ship a Splunk S2S (TCP 9997) receiver. "
                    "Replace upstream Universal Forwarders directly with LyftData Edge Workers "
                    "(generated from your deployment-apps), OR during a phased cutover point UFs "
                    "at a temporary Heavy Forwarder forwarding via HEC into LyftData `http-server`."
                )
            elif kind in ("perfmon", "WinRegMon", "fschange"):
                status = "red"
                notes.append(
                    f"Splunk `{kind}://` input has no native 1:1 connector in LyftData 3.0. "
                    "Replace with a scheduled `exec` input (PowerShell / TypePerf / OS telemetry) "
                    "or OpenTelemetry Collector hostmetrics -> LyftData `open-telemetry` input."
                )
            elif kind == "other":
                status = "red"
                notes.append(f"Unrecognized input stanza `[{stanza_name}]`; review manually.")
            elif kind == "WinEventLog":
                raw_map = {k: sv.value for k, sv in stanza.settings.items()}
                wl_all = collect_winlog_filter_values(raw_map, "whitelist")
                bl_all = collect_winlog_filter_values(raw_map, "blacklist")
                _, complex_wl, wl_note = _winlog_xpath_from_lists(wl_all, bl_all)
                if complex_wl:
                    status = "amber"
                    notes.append(wl_note)
                if stanza.get_bool("renderXml", False):
                    notes.append(
                        "Splunk `renderXml = true` is unnecessary in LyftData: `windows-event-log` emits "
                        "structured JSON fields natively."
                    )
            elif kind == "script":
                status = "amber"
                notes.append(
                    "Verify the script path, working directory, interpreter, and execution permissions on target "
                    "LyftData Edge Workers before enabling the `exec` input."
                )
            elif kind in ("monitor", "batch"):
                if stanza.get("host_regex") or stanza.get("host_segment"):
                    status = "amber"
                    notes.append(
                        "Splunk `host_regex`/`host_segment` detected; extract host from `source` field "
                        "using a LyftData `extract` action and verify in Run & Trace."
                    )
                if stanza.get("crcSalt"):
                    notes.append(
                        f"Splunk `crcSalt = {stanza.get('crcSalt')}` noted; LyftData `files` uses "
                        "`dev-inode` or explicit `checksum` fingerprinting."
                    )
            elif kind == "http":
                notes.append(
                    "Splunk HEC receiver mapped to LyftData `http-server` input; verify HEC token header "
                    "validation and TLS settings before exposing beyond localhost."
                )

            index_rules, search_objs, dynamic_indexes = _analyze_props_and_transforms(
                bundle, sourcetype, scope, source_target=target, host=host
            )
            for rule in index_rules:
                if rule.status == "amber" and status == "green":
                    status = "amber"
                if rule.kind == "multiline":
                    notes.append(rule.detail)
                elif rule.kind == "route_index":
                    notes.append(
                        f"Dynamic index transform `{rule.name}` routes matching events to "
                        f"`index={rule.params.get('target_index')}`; use `--output-mode axiom-hec` "
                        "or per-dataset conditional routing so batches never mix datasets."
                    )

            for sobj in search_objs:
                sig = (sobj.sourcetype, sobj.key, sobj.value)
                if sig not in seen_search_keys:
                    seen_search_keys.add(sig)
                    all_search_objs.append(sobj)

            raw_settings = {k: sv.value for k, sv in sorted(stanza.settings.items())}
            base_name = f"splunk-{app_name}-{kind}-{slugify(target or stanza_name)}"
            item = InputItem(
                stanza=stanza_name,
                scope=scope,
                kind=kind,
                target=target,
                disabled=disabled,
                index=index,
                axiom_dataset=axiom_dataset,
                sourcetype=sourcetype,
                host=host,
                serverclasses=matched_classes,
                placement_groups=placement_groups,
                status=status,
                job_name=unique_job_name(base_name),
                notes=notes,
                index_time_rules=index_rules,
                search_time_objects=search_objs,
                dynamic_target_indexes=dynamic_indexes,
                security_ocsf_candidate=is_security_sourcetype(sourcetype),
                raw_settings=raw_settings,
                sources=list(stanza.sources),
            )
            if disabled:
                disabled_inputs.append(item)
            else:
                enabled_inputs.append(item)

    # Build deduplicated target Axiom dataset plan
    dataset_map: dict[str, DatasetPlan] = {}

    def ensure_dataset(splunk_idx, sourcetype=None, from_indexes_conf=False, retention_days=None):
        ds_name, remapped, reason = normalize_axiom_dataset(splunk_idx)
        entry = dataset_map.get(splunk_idx)
        if entry is None:
            entry = DatasetPlan(
                splunk_index=splunk_idx,
                axiom_dataset=ds_name,
                remapped=remapped,
                remap_reason=reason,
                retention_days=retention_days,
                from_indexes_conf=from_indexes_conf,
            )
            dataset_map[splunk_idx] = entry
        if from_indexes_conf:
            entry.from_indexes_conf = True
        if retention_days is not None and entry.retention_days is None:
            entry.retention_days = retention_days
        if sourcetype and sourcetype not in entry.sourcetypes:
            entry.sourcetypes.append(sourcetype)
        if sourcetype and is_security_sourcetype(sourcetype):
            entry.ocsf_cim_candidate = True
        return entry

    for idx_name, stanza in sorted(bundle.indexes.items()):
        if idx_name.lower() in ("default",) or idx_name.startswith("volume:"):
            continue
        frozen = stanza.get("frozenTimePeriodInSecs")
        days = int(frozen) // 86400 if (frozen and frozen.isdigit()) else None
        ensure_dataset(idx_name, from_indexes_conf=True, retention_days=days)

    for inp in enabled_inputs:
        if inp.status == "red" and inp.kind == "splunktcp":
            continue
        ensure_dataset(inp.index, sourcetype=inp.sourcetype)
        for dyn in inp.dynamic_target_indexes:
            ensure_dataset(dyn, sourcetype=inp.sourcetype)

    return MigrationPlan(
        etc_root=bundle.etc_root,
        files_read=bundle.files_read,
        serverclasses=serverclasses,
        outputs=outputs,
        inputs=enabled_inputs,
        disabled_inputs=disabled_inputs,
        datasets=[dataset_map[k] for k in sorted(dataset_map)],
        search_time_objects=sorted(all_search_objs, key=lambda o: (o.sourcetype, o.key)),
        community_deny_list=deny_list,
    )
