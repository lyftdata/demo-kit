"""KIT_TZ: receipt timestamps in the kit's time zone, run ids in UTC, a clear error for an unknown zone."""
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"


def kitapi(tz, expr):
    env = dict(os.environ, TZ=tz)
    code = f"import sys; sys.path.insert(0, {str(TOOLS)!r}); import kitapi; print({expr})"
    return subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, timeout=30)


class KitTzTest(unittest.TestCase):
    def test_receipt_timestamps_carry_the_kit_offset(self):
        self.assertTrue(kitapi("UTC", "kitapi.now_iso()").stdout.strip().endswith("+00:00"))
        self.assertTrue(kitapi("Africa/Johannesburg", "kitapi.now_iso()").stdout.strip().endswith("+02:00"))

    def test_run_ids_are_utc_whatever_the_zone(self):
        for tz in ("UTC", "Africa/Johannesburg", "America/New_York"):
            out = kitapi(tz, "kitapi.run_stamp()").stdout.strip()
            self.assertRegex(out, r"^\d{8}T\d{6}Z$", tz)

    def test_unknown_zone_fails_with_a_clear_message(self):
        result = kitapi("Not/AZone", "kitapi.now_iso()")
        self.assertEqual(result.returncode, 2)   # not 1: the kit reads 1 as "unlicensed"
        self.assertIn("is not an IANA time zone name", result.stderr)
        self.assertFalse(re.search(r"Traceback", result.stderr))

    def test_latest_run_prefers_a_utc_run_over_older_local_ids(self):
        sys.path.insert(0, str(TOOLS))
        import query
        import receipts
        with tempfile.TemporaryDirectory() as tmp:
            old_run = receipts.RUN
            receipts.RUN = pathlib.Path(tmp)
            try:
                # 17:00 +02:00 (v1, local) is 15:00 UTC: the 15:30 UTC run is the later one.
                for name in ("cd4-public-20261214T170000", "cd4-public-20261214T153000Z"):
                    (receipts.RUN / name).mkdir()
                    (receipts.RUN / name / "generator.json").write_text("{}")
                self.assertEqual(query.latest_run(), "cd4-public-20261214T153000Z")
            finally:
                receipts.RUN = old_run


if __name__ == "__main__":
    unittest.main()
