"""The kit's synthetic generators are deterministic and exercise what the demos claim.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import agent_harness  # noqa: E402
import panos_synth  # noqa: E402

# Pinned so an accidental change to the generator is caught. Update deliberately, with the README numbers.
CD4_DEFAULT_SHA256 = "838a08a0e2c9ffe6a7596973972637491f77563177631473487e3777ed18f4a0"


class PanosSynthTest(unittest.TestCase):
    def test_same_seed_same_bytes(self):
        a = panos_synth.summary(panos_synth.corpus(240, 7))
        b = panos_synth.summary(panos_synth.corpus(240, 7))
        self.assertEqual(a, b)
        self.assertEqual(a["corpus_sha256"], CD4_DEFAULT_SHA256)

    def test_other_seed_differs(self):
        self.assertNotEqual(panos_synth.summary(panos_synth.corpus(240, 7))["corpus_sha256"],
                            panos_synth.summary(panos_synth.corpus(240, 8))["corpus_sha256"])

    def test_mix_exercises_the_reduction_classifier(self):
        s = panos_synth.summary(panos_synth.corpus(240, 7))
        self.assertGreater(s["expected_retained"], 0)
        self.assertGreater(s["expected_not_retained"], 0)
        self.assertEqual(s["expected_retained"] + s["expected_not_retained"], 240)
        for kind in ("traffic_allow", "gp_latency", "threat"):
            self.assertGreater(s["by_kind"].get(kind, 0), 0, kind)

    def test_every_event_is_labelled_synthetic_with_a_unique_id(self):
        rows = panos_synth.corpus(240, 7)
        self.assertTrue(all(e["labels"]["synthetic"] for _, _, e in rows))
        self.assertEqual(len({e["event"]["id"] for _, _, e in rows}), 240)

    def test_silence_plan_publishes_every_event_once(self):
        rows = panos_synth.corpus(240, 7)
        phase1, live, paused = panos_synth.plan(rows)
        ids = [e["event"]["id"] for _, _, e in phase1 + live + paused]
        self.assertEqual(sorted(ids), sorted(e["event"]["id"] for _, _, e in rows))
        self.assertEqual({f for f, _, _ in live}, {panos_synth.FEEDS[0]})
        self.assertEqual({f for f, _, _ in paused}, {panos_synth.FEEDS[1]})
        self.assertTrue(live and paused)


class AgentHarnessFixtureTest(unittest.TestCase):
    def test_fixture_is_deterministic_and_drifts(self):
        rows = agent_harness.fixture_rows()
        self.assertEqual(rows, agent_harness.fixture_rows())
        self.assertTrue(all("latency_ms" in r for r in rows if r["schema_version"] == 1))
        self.assertTrue(all(isinstance(r["duration_ms"], str) and "latency_ms" not in r
                            for r in rows if r["schema_version"] == 2))

    def test_expected_breaches(self):
        exp = agent_harness.expected(agent_harness.fixture_rows())
        self.assertEqual((exp["rows"], exp["breaches"], exp["breaches_v1"], exp["breaches_v2"]), (40, 12, 4, 8))

    def test_starter_job_is_declarative(self):
        job = agent_harness.starter_job()
        kinds = {k for action in job["actions"] for k in action}
        self.assertFalse(kinds & {"script", "java-script"})


if __name__ == "__main__":
    unittest.main()
