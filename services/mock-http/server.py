"""Mock SIEM / mock webhook (generic HTTP).

A documented generic receiver for local demos. It does not imitate any vendor
API. Contract:

  POST /ingest   body: one JSON object, a JSON array, or NDJSON
                 200 {"accepted": N, "rejected": M}
  GET  /readback 200 {"count": N, "rows": [...]}   (rows in arrival order)
  GET  /health   200 {"status": "ok"}

Rows are appended to /data/<name>.jsonl so readback survives a restart.
"""
import argparse
import json
import pathlib
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

parser = argparse.ArgumentParser()
parser.add_argument("--name", required=True)
parser.add_argument("--port", type=int, default=8080)
parser.add_argument("--data-dir", default="/data")
args = parser.parse_args()
store = pathlib.Path(args.data_dir) / f"{args.name}.jsonl"
store.parent.mkdir(parents=True, exist_ok=True)
lock = threading.Lock()


def parse(raw):
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return [], 0
    try:
        whole = json.loads(text)
        items = whole if isinstance(whole, list) else [whole]
        return [i for i in items if isinstance(i, dict)], sum(1 for i in items if not isinstance(i, dict))
    except json.JSONDecodeError:
        pass
    rows, rejected = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            rejected += 1
            continue
        if isinstance(item, dict):
            rows.append(item)
        else:
            rejected += 1
    return rows, rejected


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path.split("?")[0] != "/ingest":
            return self.reply(404, {"error": "not_found"})
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        rows, rejected = parse(raw)
        with lock, store.open("a", encoding="utf-8") as out:
            for row in rows:
                out.write(json.dumps(row, sort_keys=True) + "\n")
        self.reply(200, {"accepted": len(rows), "rejected": rejected})

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            return self.reply(200, {"status": "ok"})
        if path != "/readback":
            return self.reply(404, {"error": "not_found"})
        with lock:
            lines = store.read_text(encoding="utf-8").splitlines() if store.exists() else []
        rows = [json.loads(line) for line in lines if line.strip()]
        self.reply(200, {"count": len(rows), "rows": rows})

    def log_message(self, *_):
        pass


# Stop on SIGTERM so `docker compose down` doesn't wait out the stop timeout. shutdown() must run off the
# serving thread. Taking the lock afterwards, and keeping it, lets an in-flight append finish and stops any other
# request thread from starting one while the process exits.
server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
server.serve_forever()
lock.acquire()
