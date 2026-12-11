#!/usr/bin/env python3
# Practice webhook receiver for the LyftData training episodes: a stand-in destination you run yourself, not a LyftData component.
"""Practice webhook receiver (Python standard library only).

A small loopback HTTP server that plays the external system an `http-post` output delivers to. It proves which token
arrived without ever storing it.

POST <any path>   The body is JSON, a JSON array or NDJSON. Each record is appended to DATA/received.jsonl with the
                  receive time, the path, a MASKED Authorization proof ("Bearer ****" plus the token's last 4
                  characters, the first 12 hex digits of sha256(token), and whether sha256(token) equals the expected
                  hash) and the record itself. The raw token is never logged, stored or echoed. Replies
                  200 {"accepted": n}; a body that isn't JSON gets 400.
GET  /health      200 {"ok": true}

The expected hash is computed once at start from the token file; only the hash is kept in memory. Keep the token file
private (mode 0600). Loopback only; use synthetic data.

    (umask 077; openssl rand -hex 16 > webhook.token)
    python3 receiver.py --port 3512 --data received --token-file webhook.token
"""
import argparse
import datetime
import hashlib
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOCK = threading.Lock()
SAST = datetime.timezone(datetime.timedelta(hours=2))  # the training captures' time zone; the field is received_sast
ARGS = None
EXPECTED = None


def parse(body):
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return []
    try:
        value = json.loads(text)
        return value if isinstance(value, list) else [value]
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def auth_proof(header):
    if not header:
        return {"authorization": None, "token_sha256_matches": False}
    scheme, _, token = header.partition(" ")
    digest = hashlib.sha256(token.encode()).hexdigest()
    return {"authorization": f"{scheme} ****{token[-4:]}" if len(token) > 8 else f"{scheme} ****",
            "token_sha256_prefix": digest[:12], "token_sha256_matches": digest == EXPECTED}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            records = parse(body)
        except ValueError:
            return self.reply(400, {"error": "not JSON"})
        proof = auth_proof(self.headers.get("Authorization"))
        now = datetime.datetime.now(SAST).isoformat(timespec="milliseconds")
        with LOCK, open(Path(ARGS.data) / "received.jsonl", "a") as out:
            for record in records:
                out.write(json.dumps({"received_sast": now, "path": self.path, **proof, "body": record}) + "\n")
        print(f"{now} POST {self.path} records={len(records)} auth={proof['authorization']} "
              f"match={proof['token_sha256_matches']}", flush=True)
        self.reply(200, {"accepted": len(records)})

    def do_GET(self):
        self.reply(200, {"ok": True}) if self.path == "/health" else self.reply(404, {"error": "unknown route"})

    def log_message(self, *args):  # no default access log
        pass


def load_expected(token_file):
    path = Path(token_file)
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        print(f"warning: {path} is readable by others; keep it private: chmod 600 {path}", file=sys.stderr, flush=True)
    return hashlib.sha256(path.read_text().strip().encode()).hexdigest()


def main(argv=None):
    global ARGS, EXPECTED
    ap = argparse.ArgumentParser(description="Practice webhook receiver (not a LyftData component).")
    ap.add_argument("--port", type=int, default=3512)
    ap.add_argument("--data", required=True, help="directory for received.jsonl")
    ap.add_argument("--token-file", required=True, help="file holding the expected bearer token (mode 0600)")
    ARGS = ap.parse_args(argv)
    EXPECTED = load_expected(ARGS.token_file)
    Path(ARGS.data).mkdir(parents=True, exist_ok=True)
    print(f"practice receiver on 127.0.0.1:{ARGS.port}, expected token sha256 {EXPECTED[:12]}…", flush=True)
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
