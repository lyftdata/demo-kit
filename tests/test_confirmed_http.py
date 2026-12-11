"""confirmed-http: the demo record store, the 7-request fixture, the gate's response settings and the receipt checks.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services/record-store"))

import confirmed_http  # noqa: E402
import record_store  # noqa: E402

FIXTURE = ROOT / "fixtures/confirmed-http/requests.json"


class RecordStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = record_store.Store(self.tmp.name, stall_seconds=0.05, hang_seconds=0.1)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), record_store.handler_for(self.store))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def call(self, method, path, body=None):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        req = urllib.request.Request(self.base + path, data=data, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_store_fsyncs_then_201_with_receipt_and_duplicate_is_200(self):
        status, receipt = self.call("POST", "/records", {"event_id": "ord-1", "amount": 1})
        self.assertEqual(status, 201)
        self.assertEqual((receipt["stored"], receipt["duplicate"]), (True, False))
        self.assertEqual(len(receipt["sha256"]), 64)
        self.assertIn("fsync_ms", receipt)
        status, again = self.call("POST", "/records", {"event_id": "ord-1", "amount": 1})
        self.assertEqual((status, again["duplicate"], again["sha256"]), (200, True, receipt["sha256"]))
        status, listing = self.call("GET", "/records")
        self.assertEqual(listing["label"], "demo system-of-record, not a LyftData component")
        self.assertEqual([r["record_id"] for r in listing["records"]], ["ord-1"])
        self.assertEqual(listing["records"][0]["sha256"], receipt["sha256"])

    def test_bad_record_is_400_and_stall_modes_store_nothing(self):
        self.assertEqual(self.call("POST", "/records", b"{not json")[0], 400)
        self.assertEqual(self.call("POST", "/records", {"event_id": "../etc"})[0], 400)
        for mode in ("503", "hang"):
            self.assertEqual(self.call("POST", "/stall", {"mode": mode}), (200, {"stall": mode}))
            status, body = self.call("POST", "/records", {"event_id": f"ord-{mode}"})
            self.assertEqual((status, body["stored"], body["retry_after_seconds"]), (503, False, 5))
        self.assertEqual(self.call("POST", "/stall", {"mode": "nope"})[0], 400)
        self.call("POST", "/stall", {"mode": "off"})
        self.assertEqual(self.call("GET", "/records")[1]["count"], 0)


class FixtureAndJobsTest(unittest.TestCase):
    def test_fixture_is_the_seven_row_r1_table(self):
        rows = confirmed_http.fixture("20990101T000000", FIXTURE)
        self.assertEqual([r["n"] for r in rows], list(range(1, 8)))
        self.assertEqual([r["expect"]["status"] for r in rows], [401, 400, 204, 202, 202, 503, 503])
        self.assertEqual([r["expect"]["retry_after"] for r in rows], [None] * 5 + ["5", None])
        self.assertEqual([r["stall"] for r in rows], ["off"] * 5 + ["503", "hang"])
        self.assertEqual({r["order_id"] for r in rows if r["expect"]["stored"]},
                         {"ord-20990101T000000-0004", "ord-20990101T000000-0005"})
        self.assertIn('"id":"ord-20990101T000000-0004"', rows[3]["body"])
        self.assertNotIn("{order_id}", "".join(r["body"] for r in rows))
        with self.assertRaises(ValueError):
            json.loads(rows[1]["body"])   # row 2 really is malformed

    def test_gate_holds_the_caller_with_an_8s_deadline_and_allows_retry_after(self):
        gate, accept, reply = confirmed_http.jobs()
        resp = gate["input"]["http-server"]["response"]
        self.assertEqual((resp["mode"], resp["timeout-seconds"], resp["timeout-status-code"]),
                         ("wait-for-workflow", 8, 503))
        self.assertEqual(resp["response-header-allowlist"], ["retry-after"])
        self.assertIn("Bearer demo-token-0000", gate["actions"][0]["java-script"]["source"])
        call = accept["actions"][1]["call"]
        self.assertEqual(call["http"]["url"], "http://record-store:8080/records")
        self.assertIn("response-complete", accept["output"])
        self.assertIn("response-complete", reply["output"])

    def test_receipt_checks_need_the_store_rows_behind_every_202(self):
        stamp = "20990101T000000"
        rows = confirmed_http.fixture(stamp, FIXTURE)
        sha = {r["order_id"]: f"{r['n']:064d}" for r in rows}
        outcomes = []
        for r in rows:
            exp = r["expect"]
            body = {"archived": True, "record_sha256": sha[r["order_id"]]} if exp["status"] == 202 else None
            outcomes.append(dict(n=r["n"], label=r["label"], order_id=r["order_id"], expected=exp, ok=True,
                                 status=exp["status"], retry_after=exp["retry_after"], elapsed_ms=1.0, json=body))
        stored = [{"record_id": o, "sha256": sha[o]} for o in sorted(sha) if o.endswith(("0004", "0005"))]
        listing = {"label": record_store.LABEL, "records": stored + [{"record_id": "ord-other-0001", "sha256": "x"}]}
        checks, run_rows = confirmed_http.evaluate(rows, outcomes, listing, stamp)
        self.assertTrue(all(c["passed"] for c in checks), [c for c in checks if not c["passed"]])
        self.assertEqual(len(run_rows), 2)
        # A 202 whose record is missing from the store fails the receipt.
        checks, _ = confirmed_http.evaluate(rows, outcomes, dict(listing, records=stored[:1]), stamp)
        failed = {c["name"] for c in checks if not c["passed"]}
        self.assertIn("no request received 202 unless its record is in the record store", failed)


class ManifestTest(unittest.TestCase):
    def test_manifest_names_the_kit_workflow_and_the_fixture(self):
        m = json.loads((ROOT / "manifests/confirmed-http.json").read_text())
        self.assertEqual(m["workflow"], {"ref": "kit-confirmed-http-intake@1", "owner": "kit"})
        self.assertEqual(m["datagen"]["fixture"], "fixtures/confirmed-http/requests.json")
        self.assertTrue(any("not a LyftData component" in d for d in m["dependencies"]))


if __name__ == "__main__":
    unittest.main()
