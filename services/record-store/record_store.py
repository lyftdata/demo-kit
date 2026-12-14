"""Demo record store: a demo system-of-record, not a LyftData component.

POST /records stores one JSON record durably. It writes a temp file, fsyncs it, renames it into place and fsyncs the
directory, and only then answers 201 with a receipt:
    {"stored": true, "duplicate": false, "record_id": ..., "sha256": ..., "bytes": ..., "fsync_ms": ..., "fsynced_at": ...}
A repeated record_id answers 200 with duplicate: true and stores nothing new. A record needs an `event_id` made of
letters, digits, '-' and '_' (400 otherwise).

Control and readback (for the kit runner and the learner):
    POST /stall {"mode": "503"}   the next writes wait --stall-seconds, store nothing, answer 503 with retry_after_seconds 5
    POST /stall {"mode": "hang"}  the next writes wait --hang-seconds (longer than any caller waits), store nothing
    POST /stall {"mode": "off"}   normal writes again
    GET  /records                 every stored record: record_id, sha256, bytes, fsynced_at
    GET  /health                  {"ok": true, "label": ...}
Every write request is appended to requests.jsonl in the data directory.

Usage: record_store.py [--port 8080] [--data-dir /data] [--stall-seconds 6] [--hang-seconds 20]
"""
import argparse
import hashlib
import json
import os
import re
import signal
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LABEL = "demo system-of-record, not a LyftData component"
RECORD_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def fsync_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.rename(tmp, path)
    dir_fd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class Store:
    def __init__(self, data_dir, stall_seconds=6.0, hang_seconds=20.0):
        self.data_dir = data_dir
        self.records_dir = os.path.join(data_dir, "records")
        self.stall_seconds, self.hang_seconds = stall_seconds, hang_seconds
        self.mode = "off"
        self.lock = threading.Lock()
        os.makedirs(self.records_dir, exist_ok=True)

    def journal(self, entry):
        with self.lock, open(os.path.join(self.data_dir, "requests.jsonl"), "a") as handle:
            handle.write(json.dumps(entry, separators=(",", ":")) + "\n")

    def write(self, raw):
        """Returns (status, body) for one POST /records."""
        received = now_iso()
        try:
            record = json.loads(raw)
            record_id = str(record["event_id"])
            if not RECORD_ID.match(record_id):
                raise ValueError(record_id)
        except (ValueError, KeyError, TypeError):
            self.journal({"received": received, "outcome": "rejected"})
            return 400, {"stored": False, "error": "record needs an event_id of letters, digits, '-' or '_'"}
        mode = self.mode
        if mode in ("503", "hang"):
            time.sleep(self.stall_seconds if mode == "503" else self.hang_seconds)
            self.journal({"received": received, "record_id": record_id, "outcome": f"stall-{mode}",
                          "answered": now_iso()})
            return 503, {"stored": False, "error": "record store write timed out", "retry_after_seconds": 5}
        path = os.path.join(self.records_dir, record_id + ".json")
        body = json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        digest = hashlib.sha256(body).hexdigest()
        with self.lock:
            if os.path.exists(path):
                duplicate = True
            else:
                duplicate = False
                started = time.monotonic()
                fsync_write(path, body)
                fsync_ms = round((time.monotonic() - started) * 1000, 2)
        if duplicate:
            self.journal({"received": received, "record_id": record_id, "outcome": "duplicate", "answered": now_iso()})
            return 200, {"stored": True, "duplicate": True, "record_id": record_id, "sha256": digest}
        fsynced = now_iso()
        self.journal({"received": received, "record_id": record_id, "outcome": "stored", "sha256": digest,
                      "bytes": len(body), "fsync_ms": fsync_ms, "fsynced_at": fsynced})
        return 201, {"stored": True, "duplicate": False, "record_id": record_id, "sha256": digest,
                     "bytes": len(body), "fsync_ms": fsync_ms, "fsynced_at": fsynced}

    def listing(self):
        rows = []
        for name in sorted(os.listdir(self.records_dir)):
            if not name.endswith(".json"):
                continue
            path = os.path.join(self.records_dir, name)
            data = open(path, "rb").read()
            rows.append({"record_id": name[:-5], "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                         "fsynced_at": datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc)
                         .isoformat(timespec="microseconds").replace("+00:00", "Z")})
        return {"label": LABEL, "count": len(rows), "stall": self.mode, "records": rows}


def handler_for(store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body):
            raw = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def body(self):
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, {"ok": True, "label": LABEL})
            if self.path == "/records":
                return self.reply(200, store.listing())
            return self.reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path == "/records":
                return self.reply(*store.write(self.body()))
            if self.path == "/stall":
                try:
                    mode = json.loads(self.body() or b"{}").get("mode", "off")
                except ValueError:
                    mode = None
                if mode not in ("off", "503", "hang"):
                    return self.reply(400, {"error": "mode must be off, 503 or hang"})
                store.mode = mode
                return self.reply(200, {"stall": mode})
            return self.reply(404, {"error": "not found"})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--data-dir", default="/data")
    parser.add_argument("--stall-seconds", type=float, default=6.0)
    parser.add_argument("--hang-seconds", type=float, default=20.0)
    args = parser.parse_args()
    store = Store(args.data_dir, args.stall_seconds, args.hang_seconds)
    print(f"record-store ({LABEL}) listening on {args.host}:{args.port}, data in {args.data_dir}", flush=True)
    # Stop on SIGTERM so `docker compose down` is quick. shutdown() must run off the serving thread; taking the
    # store lock afterwards (and keeping it) lets an in-flight fsync write or journal append finish. A stalled request (mode 503 or
    # hang) sleeps outside the lock, so it doesn't hold up the stop.
    server = ThreadingHTTPServer((args.host, args.port), handler_for(store))
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    server.serve_forever()
    store.lock.acquire()   # kept through exit: no request thread starts a write while the process exits


if __name__ == "__main__":
    main()
