"""tools/practice/receiver.py: the practice webhook receiver used in the training episodes (stdlib only)."""
import importlib.util
import json
import os
import secrets
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("practice_receiver", ROOT / "tools/practice/receiver.py")
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)

TOKEN = secrets.token_hex(16)  # a throwaway token generated per run


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PracticeReceiverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        token_file = tmp / "webhook.token"
        token_file.write_text(TOKEN + "\n")
        os.chmod(token_file, 0o600)
        self.data = tmp / "received"
        self.data.mkdir()
        receiver.ARGS = type("Args", (), {"data": str(self.data)})()
        receiver.EXPECTED = receiver.load_expected(token_file)
        self.port = free_port()
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), receiver.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def call(self, method, path, body=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def rows(self):
        return [json.loads(line) for line in (self.data / "received.jsonl").read_text().splitlines()]

    def test_health(self):
        self.assertEqual(self.call("GET", "/health"), (200, {"ok": True}))
        self.assertEqual(self.call("GET", "/nope")[0], 404)

    def test_right_token_is_masked_and_matches(self):
        order = {"service": "checkout", "event": "order.created", "amount": 42}
        self.assertEqual(self.call("POST", "/hook", json.dumps(order).encode(), TOKEN), (200, {"accepted": 1}))
        (row,) = self.rows()
        self.assertEqual(row["path"], "/hook")
        self.assertEqual(row["authorization"], f"Bearer ****{TOKEN[-4:]}")
        self.assertTrue(row["token_sha256_matches"])
        self.assertEqual(len(row["token_sha256_prefix"]), 12)
        self.assertEqual(row["body"], order)
        self.assertIn("+02:00", row["received_sast"])
        self.assertNotIn(TOKEN, (self.data / "received.jsonl").read_text())

    def test_wrong_or_missing_token_does_not_match(self):
        self.call("POST", "/hook", b'{"a": 1}', "wrong-token-value-0000")
        self.call("POST", "/hook", b'{"a": 2}')
        wrong, missing = self.rows()
        self.assertFalse(wrong["token_sha256_matches"])
        self.assertEqual(wrong["authorization"], "Bearer ****0000")
        self.assertEqual(missing["authorization"], None)
        self.assertFalse(missing["token_sha256_matches"])

    def test_ndjson_array_and_bad_json(self):
        self.assertEqual(self.call("POST", "/hook", b'{"a": 1}\n{"a": 2}\n', TOKEN), (200, {"accepted": 2}))
        self.assertEqual(self.call("POST", "/hook", b'[{"a": 3}, {"a": 4}]', TOKEN), (200, {"accepted": 2}))
        self.assertEqual(self.call("POST", "/hook", b"not json", TOKEN)[0], 400)
        self.assertEqual([r["body"]["a"] for r in self.rows()], [1, 2, 3, 4])


if __name__ == "__main__":
    unittest.main()
