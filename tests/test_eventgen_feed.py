"""The eventgen sidecar fails closed on short or inconsistent output.

Runs tools/eventgen_feed.py against a fake eventgen binary in a temporary
directory (nothing is written to the repository). Run with:
    python3 -I -m unittest discover -s tests
"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
FEED = REPO / "tools/eventgen_feed.py"
MANIFEST = json.loads((REPO / "manifests/cd4-public.json").read_text())

FAKE = textwrap.dedent('''\
    #!/usr/bin/env python3
    """Fake eventgen: FAKE_ROWS_DELTA / FAKE_REPORT_DELTA shift what it writes and reports."""
    import hashlib, json, os, sys
    a = sys.argv
    count = int(a[a.index("--count") + 1]); out = a[a.index("--output") + 1]
    rows = count + int(os.environ.get("FAKE_ROWS_DELTA", "0"))
    with open(out, "w") as fh:
        for i in range(rows):
            fh.write(json.dumps({"event": {"id": f"g-{i}"}, "class_uid": 4001}) + "\\n")
    data = open(out, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    if os.environ.get("FAKE_BAD_SHA"):
        sha = "0" * 64
    print(json.dumps({"receipt": {"event_count": rows + int(os.environ.get("FAKE_REPORT_DELTA", "0")),
                                  "sha256": sha, "seed": 7, "scenario": "incident", "generator_kind": "palo-alto"}}))
    ''')


class FeedFailsClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kit-eventgen-test-")
        root = pathlib.Path(self.tmp.name)
        self.bin = root / "bin/lyftdemo"
        self.bin.parent.mkdir()
        self.bin.write_text(FAKE)
        self.bin.chmod(0o755)
        self.allowlist = root / "allowlist.json"
        self.allowlist.write_text(json.dumps({"binaries": [{"sha256": hashlib.sha256(self.bin.read_bytes()).hexdigest()}]}))
        self.run_dir, self.input = root / "run", root / "input"
        self.count = MANIFEST["datagen"]["count"]
        self.minimum = MANIFEST["datagen"]["min_events"]

    def tearDown(self):
        self.tmp.cleanup()

    def feed(self, *extra, **env):
        full = dict(os.environ, EVENTGEN_BIN=str(self.bin), EVENTGEN_ALLOWLIST=str(self.allowlist),
                    KIT_RUN_DIR=str(self.run_dir), KIT_INPUT_DIR=str(self.input), **env)
        return subprocess.run([sys.executable, "-I", str(FEED), "--run-id", "t-1",
                               "--manifest", str(REPO / "manifests/cd4-public.json"), *extra],
                              env=full, capture_output=True, text=True)

    def published(self):
        drop = self.input / "cd4-public"
        return sorted(p.name for p in drop.iterdir()) if drop.exists() else []

    def assert_refused(self, result, fragment):
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(fragment, result.stderr)
        self.assertIn("No events were published", result.stderr)
        self.assertEqual(self.published(), [])
        self.assertFalse((self.run_dir / "t-1/generator.json").exists())

    def test_exact_output_is_published(self):
        result = self.feed()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.published(), ["t-1.jsonl"])
        gen = json.loads((self.run_dir / "t-1/generator.json").read_text())
        self.assertEqual((gen["requested_count"], gen["reported_count"], gen["parsed_count"]), (self.count,) * 3)

    def test_short_output_with_honest_receipt_fails(self):
        self.assert_refused(self.feed(FAKE_ROWS_DELTA="-1"), "count mismatch")

    def test_short_output_with_full_receipt_fails(self):
        self.assert_refused(self.feed(FAKE_ROWS_DELTA="-1", FAKE_REPORT_DELTA="1"), "count mismatch")

    def test_receipt_overstating_rows_fails(self):
        self.assert_refused(self.feed(FAKE_REPORT_DELTA="2"), "count mismatch")

    def test_count_below_manifest_minimum_fails(self):
        self.assert_refused(self.feed("--count", str(self.minimum - 1)), "below the manifest minimum")

    def test_digest_mismatch_with_own_receipt_fails(self):
        self.assert_refused(self.feed(FAKE_BAD_SHA="1"), "does not match the SHA-256")

    def test_unpinned_binary_fails(self):
        self.allowlist.write_text(json.dumps({"binaries": [{"sha256": "f" * 64}]}))
        self.assert_refused(self.feed(), "is not listed in")

    def test_missing_allowlist_fails(self):
        self.allowlist.unlink()
        self.assert_refused(self.feed(), "No local allowlist")

    def test_missing_binary_fails(self):
        self.bin.unlink()
        self.assert_refused(self.feed(), "not available")


if __name__ == "__main__":
    unittest.main()
