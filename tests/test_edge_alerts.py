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


class FakeApi:
    """Just enough of the 3.0.2 API for the deployment and Trigger bookkeeping."""

    def __init__(self, deployments, triggers):
        self.deployments, self.triggers, self.posts = deployments, triggers, []

    def get(self, route):
        if route == "/api/deployments/workflows":
            return {"items": [{"id": 3, "name": edge_alerts.WORKFLOW, "version": 1}]}
        if route == "/api/deployments":
            return {"deployments": self.deployments}
        if route == "/api/triggers":
            return self.triggers
        if route.endswith("/status"):
            return {"listener_readiness": {"status": "satisfied"}}
        raise AssertionError(route)

    def post(self, route, body=None):
        self.posts.append((route, body))
        if route.endswith("/proposals"):
            return {"id": 9}
        if route == "/api/deployments/plan":
            return {"plan_hash": "h", "jobs": []}
        if route == "/api/deployments":
            return {"id": 20}
        if route.endswith("/deactivate"):
            next(t for t in self.triggers if t["revision"] == body["revision"])["is_active"] = False
        return {}


class EdgeAlertsBookkeepingTest(unittest.TestCase):
    ref = f"{edge_alerts.WORKFLOW}@1"

    def dep(self, group):
        return {"id": 8, "name": edge_alerts.DEPLOYMENT, "workflow_id": 3, "target_group_id": group}

    def test_same_group_reuses_the_deployment(self):
        api = FakeApi([self.dep(4)], [])
        dep_id, _, _ = edge_alerts.deploy_on_group(api, {"id": 4}, self.ref)
        self.assertEqual(dep_id, 8)
        self.assertFalse([r for r, _ in api.posts if "proposals" in r or r == "/api/deployments"])

    def test_new_group_moves_with_a_proposal(self):
        api = FakeApi([self.dep(5)], [])
        dep_id, _, _ = edge_alerts.deploy_on_group(api, {"id": 4}, self.ref)
        self.assertEqual(dep_id, 8)
        routes = [r for r, _ in api.posts]
        self.assertEqual(routes[:3], ["/api/deployments/8/proposals", "/api/deployments/proposals/9/approve",
                                      "/api/deployments/proposals/9/apply"])
        self.assertEqual(api.posts[0][1]["target_group_id"], 4)

    def test_superseded_revisions_are_deactivated_newest_kept(self):
        revs = [{"slug": edge_alerts.TRIGGER, "revision": n, "is_active": True} for n in (1, 2, 3)]
        api = FakeApi([], revs)
        edge_alerts.deactivate_superseded(api)
        self.assertEqual([(t["revision"], t["is_active"]) for t in revs], [(1, False), (2, False), (3, True)])


if __name__ == "__main__":
    unittest.main()
