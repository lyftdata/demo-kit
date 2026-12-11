"""edge-alerts (E2): the Workflow's Jobs, the governed Trigger's policy, and the viewer scope.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import edge_alerts  # noqa: E402


class EdgeAlertsTest(unittest.TestCase):
    def test_trigger_handler_feeds_normalise_then_both_sinks(self):
        handler, normalize, siem, webhook = edge_alerts.jobs()
        self.assertEqual(handler["input"], {"internal-messages": {"filter-tag": edge_alerts.TAG}})
        fields = handler["actions"][0]["add"]["output-fields"]
        self.assertIn("message_data.job_event.params.run_id", fields["alert_id"])
        self.assertEqual(siem["output"]["http-post"]["url"], "http://mock-siem:8080/ingest")
        self.assertEqual(webhook["output"]["http-post"]["url"], "http://mock-webhook:8080/ingest")
        self.assertIn("worker-channel", normalize["input"])

    def test_names_and_viewer_scope(self):
        self.assertEqual(edge_alerts.TRIGGER, "kit_edge_alert_drill")
        self.assertEqual(edge_alerts.VIEWER_TENANT, "kit-demo")     # 3.0.2: non-admin users need a non-default tenant
        self.assertTrue(edge_alerts.GROUP.startswith("kit-"))


if __name__ == "__main__":
    unittest.main()
