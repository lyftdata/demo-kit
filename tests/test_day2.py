"""day2-gitops-quarantine: the gitops/ spec, the contract gate, the fixture, the CLI output parser and the receipt checks.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import day2  # noqa: E402

SPEC = ROOT / "gitops/workflows/contract-check-quarantine.workflow.yaml"
FIXTURE = ROOT / "fixtures/day2/records.jsonl"


class SpecTest(unittest.TestCase):
    def test_spec_is_the_gitops_shape_and_imports_the_kit_blueprints_at_v1(self):
        spec = day2.load_spec(SPEC)
        self.assertEqual({k for k in spec if k != "summary"}, {"name", "version", "status", "published", "manifest"})
        self.assertEqual((spec["name"], spec["version"]), (day2.WORKFLOW, 1))
        imports = spec["manifest"]["imports"]
        for name in day2.blueprints():
            self.assertIn(f"blueprints/{name}@1", " ".join(imports))
        steps = {s["id"]: s for s in spec["manifest"]["steps"]}
        # routes: router value -> output ports
        self.assertEqual(steps["gate"]["dispatch"]["routes"], {"valid": ["accepted"], "quarantine": ["quarantine"]})
        self.assertEqual(steps["accepted"]["params"]["path"], "/tmp/" + day2.LANES["accepted"])
        self.assertEqual(steps["quarantine"]["params"]["path"], "/tmp/" + day2.LANES["quarantine"])

    def test_gitops_manifest_includes_the_spec(self):
        text = (ROOT / "gitops/lyftdata-gitops.yaml").read_text()
        self.assertIn("schema_version: v1", text)
        self.assertIn("workflows/contract-check-quarantine.workflow.yaml", text)
        self.assertNotIn("  commit_sha:", text)   # ./kit gitops renders it from the repository


class GateAndFixtureTest(unittest.TestCase):
    def test_gate_is_native_dsl_with_a_condition_and_the_reason(self):
        gate = day2.blueprints()["kit-contract-gate"][1]
        kinds = [next(iter(a)) for a in gate["actions"]]
        self.assertEqual(kinds, ["add", "add"])
        self.assertIn("latency_ms", gate["actions"][1]["add"]["condition"])
        self.assertEqual(gate["actions"][1]["add"]["output-fields"]["quarantine_reason"], day2.REASON)

    def test_fixture_has_one_valid_and_one_drifted_record(self):
        rows = day2.fixture("20990101T000000", FIXTURE)
        self.assertEqual([r["expect_lane"] for r in rows], ["accepted", "quarantine"])
        valid, drift = rows
        self.assertIsInstance(valid["latency_ms"], int)
        self.assertNotIn("latency_ms", drift)
        self.assertIsInstance(drift["latency"], str)
        self.assertTrue(all(r["record_id"].startswith("day2-20990101T000000-") for r in rows))


class GitOpsParseAndChecksTest(unittest.TestCase):
    CLI = "\n".join([
        "### validate", "Connecting to Lyftdata server at http://lyftdata:3000/...", '{"summary": {"valid": 1, "invalid": 0}}',
        "### plan", '{"summary": {"create": 1, "update": 0, "delete": 0, "noop": 0}}',
        "### apply", '{"summary": {"applied": 1}}',
        "### plan", '{"summary": {"create": 0, "update": 0, "delete": 0, "noop": 1}}'])

    def records(self, stamp):
        rows = day2.fixture(stamp, FIXTURE)
        accepted = [dict(rows[0], route="valid")]
        quarantine = [dict(rows[1], route="quarantine", quarantine_reason=day2.REASON)]
        return rows, accepted, quarantine

    def test_cli_output_parses_per_verb(self):
        steps = day2.parse_gitops(self.CLI)
        self.assertEqual([v for v, _ in steps], ["validate", "plan", "apply", "plan"])
        self.assertEqual(day2.summary_counts(steps[-1][1])["noop"], 1)

    def test_checks_pass_with_gitops_and_without_it(self):
        stamp = "20990101T000000"
        rows, accepted, quarantine = self.records(stamp)
        for gitops in (day2.parse_gitops(self.CLI), []):
            checks, _ = day2.evaluate(gitops, rows, accepted, quarantine, stamp)
            self.assertTrue(all(c["passed"] for c in checks), [c for c in checks if not c["passed"]])
            self.assertEqual(any(c["name"].startswith("git-ops") for c in checks), bool(gitops))

    def test_a_second_plan_that_still_creates_fails(self):
        stamp = "20990101T000000"
        rows, accepted, quarantine = self.records(stamp)
        bad = day2.parse_gitops(self.CLI.rsplit("### plan", 1)[0] + '### plan\n{"summary": {"create": 1, "noop": 0}}')
        checks, _ = day2.evaluate(bad, rows, accepted, quarantine, stamp)
        failed = {c["name"] for c in checks if not c["passed"]}
        self.assertIn("git-ops plan -> apply -> plan again: the second plan is a no-op", failed)

    def test_a_drifted_record_in_the_accepted_lane_fails(self):
        stamp = "20990101T000000"
        rows, accepted, quarantine = self.records(stamp)
        checks, _ = day2.evaluate([], rows, accepted + quarantine, [], stamp)
        self.assertFalse(all(c["passed"] for c in checks))


if __name__ == "__main__":
    unittest.main()
