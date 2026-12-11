"""tools/query.py helpers: partition parsing, null stripping, and rebuilding a run's published records from its seed.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import panos_synth  # noqa: E402
import query  # noqa: E402
import receipts  # noqa: E402


class QueryHelpersTest(unittest.TestCase):
    def test_pause_to_alert_bound_is_under_twice_the_threshold(self):
        # PO, 11 Dec: the stalled checker ticks every timeout, so the alert fires within [timeout, 2 x timeout).
        self.assertEqual(query.PAUSE_BOUND_FACTOR, 2)

    def test_partition_from_object_path(self):
        m = query.PARTITION.search("kit-archive/cd4-public/ocsf/dt=2027-01-01/hour=08/part-00000/a.parquet")
        self.assertEqual(m.groups(), ("2027-01-01", "08"))
        self.assertIsNone(query.PARTITION.search("kit-archive/cd4-public/a.parquet"))

    def test_strip_nulls_drops_absent_struct_fields(self):
        merged = {"a": 1, "b": None, "c": {"d": None, "e": [{"f": None, "g": 2}]}}
        self.assertEqual(query.strip_nulls(merged), {"a": 1, "c": {"e": [{"g": 2}]}})

    def test_feed_records_rebuilt_from_seed_match_the_feed_stamping(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_id = "cd4-public-20990101T000000"
            old_run, old_drop = receipts.RUN, query.cd4_public.DROP_DIR
            receipts.RUN = pathlib.Path(tmp)
            query.cd4_public.DROP_DIR = str(pathlib.Path(tmp) / "no-drop")
            try:
                (pathlib.Path(tmp) / run_id).mkdir()
                (pathlib.Path(tmp) / run_id / "generator.json").write_text(json.dumps({"event_count": 24, "seed": 7}))
                recs = query.feed_records(run_id)
            finally:
                receipts.RUN, query.cd4_public.DROP_DIR = old_run, old_drop
        self.assertEqual(len(recs), 24)
        self.assertEqual(sorted(recs)[0], f"{run_id}-0000")
        expected = panos_synth.corpus(24, 7)[3][2]
        rebuilt = recs[f"{run_id}-0003"]
        self.assertEqual(rebuilt["event"]["generator_id"], expected["event"]["id"])
        self.assertEqual({k: v for k, v in rebuilt.items() if k != "event"},
                         {k: v for k, v in expected.items() if k != "event"})


if __name__ == "__main__":
    unittest.main()
