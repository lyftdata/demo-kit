"""Minimal, deterministic YAML emitter using only the Python standard library.

Avoids external PyYAML dependencies so `./kit splunk-migrate` runs directly on
any host with python3 and zero pip installs. Every emitted document is strict
YAML 1.2 compatible with LyftData's serde_yaml parser.
"""
import json
import re

_PLAIN_SAFE = re.compile(r"^[A-Za-z0-9_./:@+-][A-Za-z0-9_./:@+ -]*$")
_YAML_SPECIAL = {
    "", "true", "false", "null", "yes", "no", "on", "off", "~",
    "y", "n", "nan", ".nan", ".inf", "-.inf", "+.inf",
}
_NUMERIC_LIKE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)$")


def _format_scalar(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if "\n" in text:
        return None  # handled as block scalar by caller
    lower = text.lower()
    if (
        lower in _YAML_SPECIAL
        or _NUMERIC_LIKE.match(text)
        or text.startswith((" ", "-", "?", ":", "{", "}", "[", "]", ",", "&", "*", "#", "!", "|", ">", "'", '"', "%", "@", "`"))
        or text.endswith((" ", ":"))
        or ": " in text
        or " #" in text
        or not _PLAIN_SAFE.match(text)
    ):
        return json.dumps(text, ensure_ascii=False)
    return text


def _emit_lines(value, indent=0):
    pad = " " * indent
    if isinstance(value, dict):
        if not value:
            return [f"{pad}{{}}"]
        lines = []
        for key, item in value.items():
            key_str = _format_scalar(str(key))
            if key_str is None:
                key_str = json.dumps(str(key), ensure_ascii=False)
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{pad}{key_str}: {{}}")
                else:
                    lines.append(f"{pad}{key_str}:")
                    lines.extend(_emit_lines(item, indent + 2))
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{pad}{key_str}: []")
                else:
                    lines.append(f"{pad}{key_str}:")
                    lines.extend(_emit_lines(item, indent + 2))
            elif isinstance(item, str) and "\n" in item:
                chomp = "|-" if not item.endswith("\n") else "|"
                lines.append(f"{pad}{key_str}: {chomp}")
                for sub in item.rstrip("\n").split("\n"):
                    lines.append(f"{pad}  {sub}" if sub else "")
            else:
                lines.append(f"{pad}{key_str}: {_format_scalar(item)}")
        return lines
    if isinstance(value, list):
        if not value:
            return [f"{pad}[]"]
        lines = []
        for item in value:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{pad}- {{}}")
                else:
                    sub = _emit_lines(item, indent + 2)
                    first = sub[0][indent + 2:]
                    lines.append(f"{pad}- {first}")
                    lines.extend(sub[1:])
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{pad}- []")
                else:
                    lines.append(f"{pad}-")
                    lines.extend(_emit_lines(item, indent + 2))
            elif isinstance(item, str) and "\n" in item:
                chomp = "|-" if not item.endswith("\n") else "|"
                lines.append(f"{pad}- {chomp}")
                for sub in item.rstrip("\n").split("\n"):
                    lines.append(f"{pad}  {sub}" if sub else "")
            else:
                lines.append(f"{pad}- {_format_scalar(item)}")
        return lines
    scalar = _format_scalar(value)
    if scalar is None:
        return [f"{pad}|-"] + [f"{pad}  {s}" for s in str(value).split("\n")]
    return [f"{pad}{scalar}"]


def dump_yaml(data, header_comments=None):
    """Render a JSON-compatible Python structure as clean YAML 1.2."""
    out = []
    if header_comments:
        for line in header_comments:
            out.append(f"# {line}" if line else "#")
    out.extend(_emit_lines(data, indent=0))
    return "\n".join(out) + "\n"
