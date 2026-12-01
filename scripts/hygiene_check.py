"""Public-repo release gate (run by scripts/hygiene-check.sh).

Scans every blob in every reachable commit, every commit message, the index
and the worktree (tracked plus untracked-but-not-ignored files) for generic
problems that need no private list:

- private host paths (user home directories other than container users,
  host mount points and macOS user directories);
- non-public LyftData hostnames: any host under the LyftData domain other
  than the public ones listed in PUBLIC_LYFTDATA_HOSTS;
- internal domain suffixes (.internal, .corp, .lan, .ts.net and similar);
- token and key shapes (signed JWTs, Portal activation tokens, private keys,
  cloud and SaaS keys, credential assignments);
- files that must stay local (.env, compose.local.yaml, secrets/, local/, run/).

Text is canonicalised before matching: JSON and Unicode escapes, escaped
slashes, percent-encoding, HTML entities and NFKC are decoded repeatedly;
base64 runs of 16 characters or more are decoded and scanned; adjacent string
literals are joined (Python implicit concatenation, "+" concatenation across
quotes, JavaScript template pieces) so a value split across literals is
matched whole.

The self-test plants generated samples in every encoding; they are created at
run time in a temporary directory and never written to the repository.
"""
import argparse
import base64
import binascii
import hashlib
import html
import json
import os
import pathlib
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse

B64_MIN = 16               # shortest base64 run that is decoded

# Public hosts under the LyftData domain. Every other subdomain is non-public.
PUBLIC_LYFTDATA_HOSTS = {"", "www", "docs", "downloads"}
LYFTDATA_HOST = re.compile(r"(?i)\b((?:[a-z0-9-]+[.])*)lyftdata[.]com\b")

# Regexes are written so this file never matches itself: [/] and [.] keep the
# literal paths out of the source text.
RULES = [
    ("private host path", re.compile(r"(?i)/mnt[/]|/Users[/]|/home[/](?!nonroot\b)[\w.-]+")),
    ("internal host", re.compile(r"(?i)\b[a-z0-9-]+(?:[.][a-z0-9-]+)*[.](?:internal|intranet|corp|lan|home[.]arpa|ts[.]net)\b")),
    ("signed token (JWT)", re.compile(r"(?i)eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}")),
    ("Portal activation token", re.compile(r"(?i)\bpag_[A-Za-z0-9]{8,}")),
    ("private key", re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cloud or SaaS key", re.compile(r"(?i)\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"
                                     r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|\bAIza[0-9A-Za-z_-]{35}")),
    ("credential assignment", re.compile(r"(?i)(api[_-]?key|secret|token|password|access[_-]?key)\w*['\"]?\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]")),
    ("credential assignment", re.compile(r"^\s*(export\s+)?[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*=(\S{8,})")),
]
PLACEHOLDER = ("${", "<", "{{", "sha256:", "$(")
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % B64_MIN)

# Adjacent literals: a closing quote, optional whitespace (newlines included),
# an optional "+", an optional Python string prefix (after whitespace or "+")
# and an opening quote.
LITERAL_JOIN = re.compile(r"[\"'`]\s*\+?\s*(?:(?<=[\s+])[rRbBuUfF]{1,2})?[\"'`]")
TEMPLATE_PIECE = re.compile(r"\$\{\s*([\"'`])([^\"'`\n]*)\1\s*\}")


# ------------------------------------------------------------ canonicalise

def _unicode_escapes(match):
    raw = match.group(0)
    units = [int(raw[i + 2:i + 6], 16) for i in range(0, len(raw), 6)]
    data = b"".join(u.to_bytes(2, "little") for u in units)
    return data.decode("utf-16-le", errors="replace")


def unescape_backslash(text):
    text = re.sub(r"(?:\\u[0-9a-fA-F]{4})+", _unicode_escapes, text)
    text = re.sub(r"\\U([0-9a-fA-F]{8})", lambda m: chr(min(int(m.group(1), 16), 0x10FFFF)), text)
    text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"\\[nrt]", " ", text)
    return re.sub(r"\\([^\w\s])", r"\1", text)


def decode_once(text):
    text = html.unescape(text)
    if "%" in text:
        text = urllib.parse.unquote(text, errors="replace")
    if "\\" in text:
        text = unescape_backslash(text)
    return text


def canonical(text):
    for _ in range(6):
        decoded = decode_once(text)
        if decoded == text:
            break
        text = decoded
    return unicodedata.normalize("NFKC", text)


def join_literals(text):
    """The text with adjacent string literals joined into one literal."""
    for _ in range(4):
        joined = LITERAL_JOIN.sub("", TEMPLATE_PIECE.sub(r"\2", text))
        if joined == text:
            break
        text = joined
    return text


def _printable(text):
    if len(text) < 6:
        return False
    good = sum(1 for c in text if c.isprintable() or c in "\t\r\n")
    return good / len(text) >= 0.9


def base64_texts(text):
    out = set()
    for match in B64_RUN.finditer(text):
        run = match.group(0).rstrip("=")
        for offset in range(4):
            piece = run[offset:]
            if len(piece) < B64_MIN:
                break
            piece = piece.replace("-", "+").replace("_", "/")
            if len(piece) % 4 == 1:
                piece = piece[:-1]
            piece += "=" * (-len(piece) % 4)
            try:
                decoded = base64.b64decode(piece, validate=True).decode("utf-8")
            except (binascii.Error, ValueError):
                continue
            if _printable(decoded):
                out.add(decoded)
    return out


def views(line, depth=0):
    """Every decoded reading of one line of text."""
    seen = {line, canonical(line)}
    if depth < 2:
        for text in list(seen):
            for decoded in base64_texts(text):
                seen |= views(decoded, depth + 1)
    return seen


# ---------------------------------------------------------------- matching

def lyftdata_host_hit(text):
    return any(m.group(1).rstrip(".").lower() not in PUBLIC_LYFTDATA_HOSTS for m in LYFTDATA_HOST.finditer(text))


def scan_line(line):
    labels = set()
    for text in views(line):
        if lyftdata_host_hit(text):
            labels.add("non-public LyftData host")
        for label, rule in RULES:
            for m in rule.finditer(text):
                if label == "credential assignment" and m.group(m.lastindex).startswith(PLACEHOLDER):
                    continue
                labels.add(label)
                break
    return labels


def scan_text(where, text):
    findings, seen = [], set()
    for lineno, line in enumerate(text.splitlines(), 1):
        for label in sorted(scan_line(line)):
            findings.append(f"{where}:{lineno}: {label}")
            seen.add(label)
    joined = join_literals(text)
    if joined != text:
        for line in joined.splitlines():
            for label in sorted(scan_line(line) - seen):
                findings.append(f"{where}: (joined literals) {label}")
                seen.add(label)
    return findings


def path_findings(where, path):
    if not path:
        return []
    parts = pathlib.PurePosixPath(path).parts
    name = parts[-1] if parts else path
    if "__pycache__" in parts or name.endswith(".pyc"):
        return [f"{where}: compiled Python must not be committed"]
    if name == "LICENSE" or name.startswith("LICENSE."):
        return [f"{where}: licence file is a pending decision; do not add it"]
    if (name == ".env" or (name.startswith(".env.") and name != ".env.example") or name == "compose.local.yaml"
            or parts[0] in ("secrets", "local") or (parts[0] == "run" and path != "run/.gitkeep")):
        return [f"{where}: local-only file must never be committed"]
    return []


def scan_bytes(where, path, data):
    findings = path_findings(where, path)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return findings + [f"{where}: binary file; review and allow explicitly"]
    return findings + scan_text(where, text)


# ------------------------------------------------------------------ git

def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, check=True, capture_output=True).stdout


def cat_objects(repo, shas):
    """sha -> (type, bytes) via one cat-file --batch process."""
    if not shas:
        return {}
    raw = git(repo, "cat-file", "--batch", data="".join(s + "\n" for s in shas).encode())
    out, pos = {}, 0
    while pos < len(raw):
        nl = raw.index(b"\n", pos)
        sha, kind, size = raw[pos:nl].decode().split()
        size = int(size)
        out[sha] = (kind, raw[nl + 1:nl + 1 + size])
        pos = nl + 1 + size + 1
    return out


def scan_history(repo, reflog=False):
    rev = ["rev-list", "--objects", "--all"] + (["--reflog"] if reflog else [])
    paths = {}
    for line in git(repo, *rev).decode().splitlines():
        sha, _, path = line.partition(" ")
        paths.setdefault(sha, path)
    objects = cat_objects(repo, list(paths))
    findings, blobs, commits = [], 0, 0
    for sha, (kind, data) in objects.items():
        if kind == "blob":
            blobs += 1
            findings += scan_bytes(f"history {sha[:10]} {paths[sha]}", paths[sha], data)
        elif kind in ("commit", "tag"):
            commits += kind == "commit"
            message = data.split(b"\n\n", 1)[1] if b"\n\n" in data else b""
            findings += scan_bytes(f"{kind} {sha[:10]} message", "", message)
    return findings, blobs, commits


def scan_worktree(repo):
    root = pathlib.Path(repo)
    listed = git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0")
    files = sorted({f for f in listed if f and (root / f).is_file()})
    findings = []
    for name in files:
        findings += scan_bytes(name, name, (root / name).read_bytes())
    staged = {}
    for line in git(repo, "ls-files", "-s").decode().splitlines():
        meta, path = line.split("\t", 1)
        staged.setdefault(meta.split()[1], path)
    for sha, (_kind, data) in cat_objects(repo, list(staged)).items():
        findings += [f.replace(staged[sha], "index " + staged[sha], 1)
                     for f in scan_bytes(staged[sha], staged[sha], data)]
    for must_ignore in (".env", "compose.local.yaml", "secrets/x", "run/x", "local/x"):
        if subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", must_ignore]).returncode != 0:
            findings.append(f".gitignore must ignore {must_ignore}")
    return sorted(set(findings)), len(files)


# ---------------------------------------------------------------- self-test

def _rand(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def encodings(sample):
    def b64(s, urlsafe=False):
        enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
        return enc(f"reference: {s} (end)".encode()).decode().rstrip("=" if urlsafe else "")
    mid = len(sample) // 2
    a, b = sample[:mid], sample[mid:]
    return {
        "plain": sample,
        "upper case": sample.upper(),
        "JSON string": json.dumps({"value": sample}),
        "JSON \\u escapes": "".join(f"\\u{ord(c):04x}" for c in sample),
        "\\x escapes": "".join(f"\\x{ord(c):02x}" for c in sample),
        "escaped slashes": sample.replace("/", "\\/"),
        "percent-encoding (all)": "".join(f"%{x:02X}" for x in sample.encode()),
        "double percent-encoding": urllib.parse.quote(urllib.parse.quote(sample, safe=""), safe=""),
        "HTML decimal entities": "".join(f"&#{ord(c)};" for c in sample),
        "HTML named entities": html.escape(sample).replace("/", "&sol;").replace(".", "&period;").replace("_", "&lowbar;"),
        "base64": b64(sample),
        "base64 url-safe, unpadded": b64(sample, urlsafe=True),
        "fullwidth (NFKC)": "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in sample),
        "Python implicit concatenation": f'x = "{a}" "{b}"',
        "Python raw-prefix concatenation": f"x = r'{a}' r'{b}'",
        "Python concatenation across lines": f'x = (\n    "{a}"\n    "{b}"\n)',
        "plus concatenation": f'x = "{a}" + "{b}"',
        "mixed-quote plus concatenation": f"x = '{a}' + \"{b}\"",
        "JS template pieces": f"x = `{a}${{'{b[:1]}'}}{b[1:]}`",
        "JS template plus concatenation": f"x = `{a}` + `{b}`",
    }


def self_test():
    letters = string.ascii_letters + string.digits
    user = "u" + _rand(string.ascii_lowercase, 6)
    sub = "zq" + _rand(string.ascii_lowercase, 6)
    jwt = ".".join(base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=")
                   for p in ({"alg": "EdDSA", "typ": "JWT"}, {"sub": _rand(letters, 12), "edition": "x"})) \
        + "." + _rand(letters + "-_", 43)
    samples = [
        ("private host path", "/".join(["", "home", user, "work", "kit"])),
        ("private host path", "/".join(["", "mnt", user, "coding"])),
        ("private host path", "/".join(["", "Users", user, "kit"])),
        ("non-public LyftData host", ".".join([sub, "lyftdata", "com"])),
        ("non-public LyftData host", ".".join(["git", sub, "lyftdata", "com"])),
        ("internal host", f"build.{user}.internal"),
        ("internal host", f"{user}.corp"),
        ("internal host", f"nas.{user}.lan"),
        ("internal host", f"{user}.tail{_rand(string.ascii_lowercase, 4)}.ts.net"),
        ("signed token (JWT)", jwt),
        ("Portal activation token", "pag_" + _rand(letters, 24)),
        ("private key", "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5),
        ("cloud or SaaS key", "AKIA" + _rand(string.ascii_uppercase + string.digits, 16)),
        ("cloud or SaaS key", "ghp_" + _rand(letters, 36)),
    ]
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="kit-hygiene-selftest-"))
    misses, total = [], 0
    try:
        for label, sample in samples:
            for enc, text in encodings(sample).items():
                total += 1
                f = tmp / "planted.txt"
                f.write_text(f"config: {text} # planted\n")
                found = {x.rsplit(": ", 1)[1].replace("(joined literals) ", "") for x in scan_text("planted.txt", f.read_text())}
                if label not in found:
                    misses.append(f"{label} [{enc}] not caught")
        benign = ["Canadian radians and dialogue", "cli-home:/home/nonroot", "sha256:" + hashlib.sha256(b"x").hexdigest(),
                  base64.b64encode(b"a perfectly ordinary sentence").decode(),
                  "https://docs.lyftdata.com/guide", "https://www.lyftdata.com", "https://downloads.lyftdata.com/eap/latest/RELEASE.json",
                  "mailto:hello@lyftdata.com", "https://lyftdata.com/", "ghcr.io/lyftdata/dist:v3.0.0",
                  "LYFTDATA_ADMIN_INIT_PASSWORD=${ADMIN}", "quickstart-file-store-roundtrip@3",
                  'print("a", "b")', 'x = {"key": "value"}']
        false_positives = [b for b in benign if scan_text("benign", b)]
        # History coverage: a planted sample that is committed and then removed
        # from the worktree must still be caught, as must one in a message.
        hist = tmp / "repo"
        hist.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
        run = lambda *a: subprocess.run(["git", "-C", str(hist), *a], check=True, capture_output=True, env=env)  # noqa: E731
        run("init", "-q")
        (hist / ".gitignore").write_text(".env\ncompose.local.yaml\nsecrets/\nrun/*\nlocal/\n")
        (hist / "notes.txt").write_text(base64.b64encode(f"mirror at {sub}.lyftdata.com".encode()).decode() + "\n")
        run("add", ".")
        run("commit", "-qm", "add notes")
        run("rm", "-q", "notes.txt")
        run("commit", "-qm", "remove notes; see " + "%2F".join(["", "home", user, "x"]))
        history, _, _ = scan_history(hist)
        worktree, _ = scan_worktree(hist)
        history_ok = (any("notes.txt" in f and "LyftData host" in f for f in history)
                      and any("message" in f and "private host path" in f for f in history) and not worktree)
    finally:
        shutil.rmtree(tmp)
    print(f"self-test: {total - len(misses)}/{total} planted samples caught ({len(samples)} generated samples x {total // len(samples)} encodings)")
    print(f"self-test: benign controls: {len(benign) - len(false_positives)}/{len(benign)} clean")
    print(f"self-test: history coverage (deleted file, commit message, clean worktree): {'ok' if history_ok else 'FAILED'}")
    for m in misses:
        print("  MISS " + m, file=sys.stderr)
    for b in false_positives:
        print(f"  FALSE POSITIVE on benign control #{benign.index(b)}", file=sys.stderr)
    return not misses and not false_positives and history_ok


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--repo", default=str(pathlib.Path(__file__).resolve().parent.parent))
    p.add_argument("--self-test", action="store_true", help="plant generated samples in every encoding")
    p.add_argument("--worktree-only", action="store_true")
    p.add_argument("--history-only", action="store_true")
    p.add_argument("--reflog", action="store_true", help="also scan objects reachable only from reflogs")
    args = p.parse_args()
    if args.self_test:
        sys.exit(0 if self_test() else 1)
    findings = []
    if not args.history_only:
        wt, nfiles = scan_worktree(args.repo)
        findings += wt
        print(f"worktree: {nfiles} files and the index scanned, {len(wt)} findings")
    if not args.worktree_only:
        hist, blobs, commits = scan_history(args.repo, args.reflog)
        findings += sorted(set(hist))
        scope = "--all --reflog" if args.reflog else "--all"
        print(f"history ({scope}): {blobs} blobs and {commits} commit messages scanned, {len(set(hist))} findings")
    if findings:
        print("\n".join(findings), file=sys.stderr)
        sys.exit(1)
    print("hygiene gate passed")


if __name__ == "__main__":
    main()
