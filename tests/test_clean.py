"""./kit clean: presenter reset that keeps the licence. Fake API, temporary input root; no Docker.

Runs on the host: python3 -I -m unittest discover -s tests
"""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import clean  # noqa: E402


class FakeApi:
    def __init__(self):
        self.calls = []

    def get(self, route):
        self.calls.append(("GET", route))
        if route == "/api/deployments":
            return {"deployments": [{"id": 9, "name": "sentinel-overlay-cd4"}, {"id": 3, "name": "kit-cd4-public"}]}
        if route == "/api/credential-manager/tenants/default/credentials":
            return [{"id": "c1", "name": "sentinel-logs-ingestion"}, {"id": "c2", "name": "customer-own"}]
        raise AssertionError(route)

    def post(self, route, body=None):
        self.calls.append(("POST", route))
        return {}

    def call(self, method, route, body=None):
        self.calls.append((method, route))
        return {}


class CleanTest(unittest.TestCase):
    def test_removes_deployments_and_overlay_credentials_and_drops_but_never_the_licence(self):
        api = FakeApi()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "cd4-public").mkdir()
            (root / "cd4-public" / "a.jsonl").write_text("{}\n")
            (root / "kit-ambient").mkdir()
            (root / "kit-ambient" / "b.jsonl").write_text("{}\n")
            removed = clean.clean(api, root)
            self.assertEqual(list(root.iterdir()), [])
        self.assertEqual(removed["deployments"], ["#3 kit-cd4-public", "#9 sentinel-overlay-cd4"])
        self.assertEqual(removed["credentials"], ["sentinel-logs-ingestion"])   # not the customer's own
        self.assertEqual(removed["input_files"], 2)
        self.assertIn(("DELETE", "/api/deployments/3"), api.calls)
        self.assertIn(("DELETE", "/api/credential-manager/credentials/c1"), api.calls)
        self.assertNotIn(("DELETE", "/api/credential-manager/credentials/c2"), api.calls)
        self.assertFalse([c for c in api.calls if "licen" in c[1]])   # no licence call of any kind


class NoDeploymentManagerApi(FakeApi):
    def get(self, route):
        if route == "/api/deployments":
            raise clean.ApiError("GET", route, 403, "{}")
        if route.startswith("/api/credential-manager"):
            return {"unexpected": "shape"}
        return super().get(route)


class CleanAnonymousTest(unittest.TestCase):
    def test_anonymous_community_still_empties_the_drops(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "agent-harness").mkdir()
            (root / "agent-harness" / "r.jsonl").write_text("{}\n")
            removed = clean.clean(NoDeploymentManagerApi(), root)
        self.assertEqual((removed["deployments"], removed["credentials"], removed["input_files"]), ([], [], 1))


if __name__ == "__main__":
    unittest.main()
