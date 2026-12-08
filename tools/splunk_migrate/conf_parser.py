"""Splunk .conf parser and precedence resolver.

Parses Splunk Deployment Server (`serverclass.conf`), forwarder (`inputs.conf`,
`outputs.conf`), index-time/search-time (`props.conf`, `transforms.conf`), and
`indexes.conf` files across a read-only `$SPLUNK_HOME/etc` tree (or a single
`deployment-apps/` or app directory).
"""
from dataclasses import dataclass, field
import pathlib
import re

CONF_NAMES = (
    "serverclass.conf",
    "inputs.conf",
    "props.conf",
    "transforms.conf",
    "outputs.conf",
    "indexes.conf",
)


@dataclass
class SettingValue:
    key: str
    value: str
    source_file: str
    line: int
    scope: str
    layer: str


@dataclass
class MergedStanza:
    name: str
    scope: str
    settings: dict[str, SettingValue] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    def get(self, key, default=None):
        """Case-insensitive setting lookup."""
        if key in self.settings:
            return self.settings[key].value
        target = key.lower()
        for k, sv in self.settings.items():
            if k.lower() == target:
                return sv.value
        return default

    def get_bool(self, key, default=False):
        val = self.get(key)
        if val is None:
            return default
        low = val.strip().lower()
        if low in ("1", "true", "t", "yes", "y", "on"):
            return True
        if low in ("0", "false", "f", "no", "n", "off"):
            return False
        return default

    def items_by_prefix(self, prefix):
        """Return (key, SettingValue) pairs matching prefix (case-insensitive), sorted."""
        low = prefix.lower()
        found = [(k, sv) for k, sv in self.settings.items() if k.lower().startswith(low)]
        return sorted(found, key=lambda pair: _natural_key(pair[0]))


def _natural_key(text):
    parts = re.split(r"(\d+)", text.lower())
    return [int(p) if p.isdigit() else p for p in parts]


def parse_conf_text(text, source_file="<memory>", scope="system", layer="local"):
    """Parse one Splunk .conf file into {stanza_name: [(key, value, lineno), ...]}."""
    stanzas: dict[str, list[tuple[str, str, int]]] = {}
    current = "default"
    raw_lines = text.splitlines()
    idx = 0
    total = len(raw_lines)
    while idx < total:
        lineno = idx + 1
        line = raw_lines[idx]
        idx += 1
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        # Splunk backslash continuation across lines
        while line.endswith("\\") and idx < total:
            line = line[:-1] + raw_lines[idx]
            idx += 1
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            stanzas.setdefault(current, [])
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key:
                stanzas.setdefault(current, []).append((key, val, lineno))
    return stanzas


def detect_etc_root(path):
    """Locate the effective Splunk etc root from any snapshot directory."""
    root = pathlib.Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Splunk config path does not exist: {path}")
    if (root / "etc").is_dir() and any(
        (root / "etc" / sub).is_dir() for sub in ("system", "apps", "deployment-apps")
    ):
        return root / "etc"
    return root


def discover_conf_files(etc_root, conf_name):
    """Return ordered list of (scope, layer, rel_path, abs_path) from lowest to highest precedence."""
    root = pathlib.Path(etc_root)
    ordered = []

    def add_if_exists(scope, layer, candidate):
        if candidate.is_file():
            ordered.append((scope, layer, candidate.relative_to(root).as_posix(), candidate))

    # 1. system/default
    add_if_exists("system", "default", root / "system" / "default" / conf_name)

    # 2. apps/<app>/default then local
    apps_dir = root / "apps"
    if apps_dir.is_dir():
        for app_dir in sorted(p for p in apps_dir.iterdir() if p.is_dir()):
            scope = f"app:{app_dir.name}"
            add_if_exists(scope, "default", app_dir / "default" / conf_name)
            add_if_exists(scope, "local", app_dir / "local" / conf_name)

    # 3. deployment-apps/<app>/default then local
    dep_dir = root / "deployment-apps"
    if dep_dir.is_dir():
        for app_dir in sorted(p for p in dep_dir.iterdir() if p.is_dir()):
            scope = f"deployment-app:{app_dir.name}"
            add_if_exists(scope, "default", app_dir / "default" / conf_name)
            add_if_exists(scope, "local", app_dir / "local" / conf_name)

    # 4. system/local
    add_if_exists("system", "local", root / "system" / "local" / conf_name)

    # 5. Single-app or flat directory fallback (default/local or direct *.conf)
    if not ordered:
        app_label = f"app:{root.name}"
        add_if_exists(app_label, "default", root / "default" / conf_name)
        add_if_exists(app_label, "local", root / "local" / conf_name)
        add_if_exists(app_label, "local", root / conf_name)
        # Also allow pointing directly at a deployment-apps/ directory
        if not ordered:
            for child in sorted(p for p in root.iterdir() if p.is_dir() and p.name not in ("default", "local")):
                scope = f"deployment-app:{child.name}"
                add_if_exists(scope, "default", child / "default" / conf_name)
                add_if_exists(scope, "local", child / "local" / conf_name)

    return ordered


def _merge_into(target_map, scope, layer, rel_path, parsed):
    for stanza_name, entries in parsed.items():
        stanza = target_map.get(stanza_name)
        if stanza is None:
            stanza = MergedStanza(name=stanza_name, scope=scope)
            target_map[stanza_name] = stanza
        if rel_path not in stanza.sources:
            stanza.sources.append(rel_path)
        for key, val, lineno in entries:
            # Replace case-insensitive key if it already existed to mimic Splunk precedence
            existing_key = next((k for k in stanza.settings if k.lower() == key.lower()), None)
            if existing_key is not None and existing_key != key:
                del stanza.settings[existing_key]
            stanza.settings[key] = SettingValue(
                key=key,
                value=val,
                source_file=rel_path,
                line=lineno,
                scope=scope,
                layer=layer,
            )


@dataclass
class SplunkConfigBundle:
    etc_root: str
    files_read: list[str]
    serverclass: dict[str, MergedStanza]
    inputs_by_scope: dict[str, dict[str, MergedStanza]]
    props_by_scope: dict[str, dict[str, MergedStanza]]
    props_global: dict[str, MergedStanza]
    transforms_by_scope: dict[str, dict[str, MergedStanza]]
    transforms_global: dict[str, MergedStanza]
    outputs: dict[str, MergedStanza]
    indexes: dict[str, MergedStanza]

    def resolve_props(self, sourcetype, scope=None, source_target=None, host=None):
        """Return merged props.conf stanza for sourcetype (plus matching source:: / host:: stanzas)."""
        if not sourcetype and not source_target and not host:
            return None
        merged = MergedStanza(name=sourcetype or source_target or host or "default", scope=scope or "global")
        found = False

        def apply_stanza(candidate):
            nonlocal found
            if candidate is None:
                return
            found = True
            for src in candidate.sources:
                if src not in merged.sources:
                    merged.sources.append(src)
            for key, sv in candidate.settings.items():
                existing = next((k for k in merged.settings if k.lower() == key.lower()), None)
                if existing is not None and existing != key:
                    del merged.settings[existing]
                merged.settings[key] = sv

        def matching_qualified(stanza_map, prefix, value):
            if not stanza_map or not value:
                return []
            matches = []
            for name, stanza in sorted(stanza_map.items()):
                if not name.startswith(prefix):
                    continue
                pattern = name[len(prefix):]
                # Splunk uses `...` as wildcard in source:: / host:: stanzas
                regex_str = "^" + re.escape(pattern).replace(r"\.\.\.", ".*").replace(r"\*", ".*") + "$"
                try:
                    if re.match(regex_str, value):
                        matches.append(stanza)
                except re.error:
                    continue
            return matches

        # Splunk precedence: sourcetype < host:: < source:: (global then app-local)
        if sourcetype:
            apply_stanza(self.props_global.get(sourcetype))
            if scope:
                apply_stanza((self.props_by_scope.get(scope) or {}).get(sourcetype))
        for st in matching_qualified(self.props_global, "host::", host):
            apply_stanza(st)
        if scope:
            for st in matching_qualified(self.props_by_scope.get(scope), "host::", host):
                apply_stanza(st)
        for st in matching_qualified(self.props_global, "source::", source_target):
            apply_stanza(st)
        if scope:
            for st in matching_qualified(self.props_by_scope.get(scope), "source::", source_target):
                apply_stanza(st)

        return merged if found else None

    def resolve_transform(self, name, scope=None):
        if scope and name in (self.transforms_by_scope.get(scope) or {}):
            return self.transforms_by_scope[scope][name]
        return self.transforms_global.get(name)


def load_splunk_etc(path):
    """Load and resolve all relevant Splunk .conf files under `path`."""
    etc_root = detect_etc_root(path)
    files_read = []

    def load_global(conf_name):
        merged: dict[str, MergedStanza] = {}
        for scope, layer, rel_path, abs_path in discover_conf_files(etc_root, conf_name):
            files_read.append(rel_path)
            parsed = parse_conf_text(abs_path.read_text(encoding="utf-8", errors="replace"), rel_path, scope, layer)
            _merge_into(merged, scope, layer, rel_path, parsed)
        return merged

    def load_scoped_and_global(conf_name):
        by_scope: dict[str, dict[str, MergedStanza]] = {}
        glob: dict[str, MergedStanza] = {}
        for scope, layer, rel_path, abs_path in discover_conf_files(etc_root, conf_name):
            files_read.append(rel_path)
            parsed = parse_conf_text(abs_path.read_text(encoding="utf-8", errors="replace"), rel_path, scope, layer)
            scope_map = by_scope.setdefault(scope, {})
            _merge_into(scope_map, scope, layer, rel_path, parsed)
            _merge_into(glob, scope, layer, rel_path, parsed)
        return by_scope, glob

    serverclass = load_global("serverclass.conf")
    inputs_by_scope, _ = load_scoped_and_global("inputs.conf")
    props_by_scope, props_global = load_scoped_and_global("props.conf")
    transforms_by_scope, transforms_global = load_scoped_and_global("transforms.conf")
    outputs = load_global("outputs.conf")
    indexes = load_global("indexes.conf")

    return SplunkConfigBundle(
        etc_root=str(etc_root),
        files_read=sorted(set(files_read)),
        serverclass=serverclass,
        inputs_by_scope=inputs_by_scope,
        props_by_scope=props_by_scope,
        props_global=props_global,
        transforms_by_scope=transforms_by_scope,
        transforms_global=transforms_global,
        outputs=outputs,
        indexes=indexes,
    )
