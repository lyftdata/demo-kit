"""KIT_TZ: receipt timestamps in the kit's time zone, run ids in UTC, a clear error for an unknown zone."""
import os
import pathlib
import re
import subprocess
import sys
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
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not an IANA time zone name", result.stderr)
        self.assertFalse(re.search(r"Traceback", result.stderr))


if __name__ == "__main__":
    unittest.main()
