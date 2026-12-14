"""Turnkey startup: ./kit doctor's start card, the Operator bootstrap and ./kit mcp print-config.

Fake API only: no Docker, no Server, no provider key. Runs on the host: python3 -I -m unittest discover -s tests
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import doctor  # noqa: E402
import kit_operator  # noqa: E402
from kitapi import ApiError  # noqa: E402

spec = importlib.util.spec_from_file_location("kit_mcp", ROOT / "scripts/kit_mcp.py")
kit_mcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit_mcp)


def ai_config(revision=0, bound=None, ready=False):
    profiles = {}
    if bound:
        profiles[kit_operator.PROFILE] = {"provider_id": "openai", "model_id": bound, "reasoning_effort": "low",
                                          "credential_id": "c1"}
    return {"revision": revision, "configuration": {
        "runtime_enabled": bool(bound), "assistant_bindings": {"default": kit_operator.PROFILE if bound else None},
        "provider_profiles": profiles, "host_settings": {"provider_profile_ids": [], "product_feature_ids": [],
                                                         "allowed_egress_hosts": [], "credential_audiences": []}},
        "provider_catalog": [{"profile_id": "openai-sol", "provider_id": "openai", "credential_audience": "aud",
                              "allowed_egress_hosts": ["api.openai.com"]}]}


class FakeApi:
    def __init__(self, ready_after_verify=True, selectable=("gpt-6.1-sol",), stall_age_s=None, licence=None,
                 pressure_age_s=None, accounts=(), setup_error=None, raw_logs=None):
        self.conf = ai_config()
        self.ready = False
        self.ready_after_verify = ready_after_verify
        self.selectable = selectable
        self.stall_age_s = stall_age_s
        self.pressure_age_s = pressure_age_s
        self.accounts = list(accounts)
        self.setup_error = setup_error
        self.raw_logs = raw_logs
        self.licence = licence or {"license_valid": True, "product_edition": {"edition": "community_plus"},
                                   "edition_name": "Community+", "features_disabled": ["audit-logs", "data-awareness"]}
        self.calls = []

    def get(self, route):
        self.calls.append(("GET", route))
        if route == "/api/embedded-ai/configuration":
            return self.conf
        if route == "/api/embedded-ai/status":
            return {"observed": {"phase": "ready" if self.ready else "disabled", "transition_generation": "2",
                                 "readiness": {"ready": self.ready, "reason_codes": [] if self.ready else ["disabled"]}}}
        if route.startswith("/api/embedded-ai/provider-accounts"):
            return {"accounts": self.accounts}
        if route == "/api/license/show":
            return self.licence
        if route == "/api/workers/list":
            return {"workers": [{"worker": "built-in-worker", "name": "Built-In Worker"}]}
        if route == "/api/workers/status":
            return [{"worker_id": "built-in-worker", "status": "Connected", "lifecycle_state": "running"}]
        if route == "/api/deployments":
            return {"deployments": [{"id": 3, "name": "kit-cd4-public", "workflow_id": 7},
                                    {"id": 9, "name": "sentinel-overlay-cd4", "workflow_id": 8},
                                    {"id": 11, "name": "kit-ambient-firewall", "workflow_id": 10},
                                    {"id": 12, "name": "my-pipeline", "workflow_id": 11}]}
        if route == "/api/deployments/workflows":
            return {"items": [{"id": 7, "name": "kit-cd4-public", "version": 3, "labels": {"category": "demo-kit"}},
                              {"id": 8, "name": "sentinel-overlay-cd4", "version": 2,
                               "labels": {"category": "demo-overlay"}},
                              {"id": 10, "name": "kit-ambient-firewall", "version": 2,
                               "labels": {"category": "demo-overlay"}},
                              {"id": 11, "name": "my-pipeline", "version": 1}]}
        if route.endswith("/status"):
            return {"totals": {"ready_assignments": 14, "drifted_assignments": 0}}
        if route.startswith("/api/workers/logs"):
            if self.raw_logs is not None:
                return self.raw_logs
            rows = []
            if self.pressure_age_s is not None:
                ts = datetime.fromtimestamp(time.time() - self.pressure_age_s, timezone.utc).isoformat()
                rows.append({"msg": "observability transport evidence at or above 80%: charged_rows=569114/691200",
                             "identity": {"timestamp": ts}})
            if self.stall_age_s is not None:
                ts = datetime.fromtimestamp(time.time() - self.stall_age_s, timezone.utc).isoformat()
                rows.append({"msg": "server canonical metrics durable intake rejected permanently: "
                                    "capacity_retry_giveup", "identity": {"timestamp": ts}})
            return rows
        raise AssertionError(route)

    def post(self, route, body=None):
        self.calls.append(("POST", route))
        if route.endswith("/provider-accounts/setup"):
            if self.setup_error:
                raise ApiError("POST", route, self.setup_error, '{"error":"provider said: key sk-leak-in-body"}')
            self.key_seen = body["api_key"]
            self.credential_sent = body["credential_id"]
            return {"account": {"credential_id": "c1"}}
        if route.endswith("/provider-models/probe"):
            return {"models": [{"model_id": m, "selectable": True} for m in self.selectable]}
        if route.endswith("/provider-connection/verify"):
            self.ready = self.ready_after_verify
            return {"state": "ready" if self.ready else "unauthorized"}
        raise AssertionError(route)

    def call(self, method, route, body=None):
        self.calls.append((method, route))
        assert method == "PUT" and route == "/api/embedded-ai/configuration"
        assert body["expected_revision"] == self.conf["revision"]
        self.conf = {**self.conf, "revision": self.conf["revision"] + 1, "configuration": body["configuration"]}
        return {"saved_revision": str(self.conf["revision"])}


class OperatorBootstrapTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = pathlib.Path(self.tmp.name) / "operator.env"
        self.patch = mock.patch.object(kit_operator, "ENV", self.env)
        self.patch.start()
        self.sleep = mock.patch.object(kit_operator.time, "sleep", lambda _s: None)
        self.sleep.start()

    def tearDown(self):
        self.patch.stop()
        self.sleep.stop()
        self.tmp.cleanup()

    def test_setup_binds_the_default_model_and_verifies_ready(self):
        self.env.write_text("OPENAI_API_KEY=sk-test-not-real\n")
        api = FakeApi()
        with mock.patch.object(kit_operator, "Api", lambda: api):
            kit_operator.cmd_setup(None)
        prof = api.conf["configuration"]["provider_profiles"][kit_operator.PROFILE]
        self.assertEqual((prof["model_id"], prof["reasoning_effort"]), ("gpt-6.1-sol", "low"))
        self.assertTrue(api.conf["configuration"]["runtime_enabled"])
        self.assertEqual(api.key_seen, "sk-test-not-real")      # the key goes to the Server only

    def test_setup_is_idempotent_once_ready(self):
        self.env.write_text("OPENAI_API_KEY=sk-test-not-real\n")
        api = FakeApi()
        api.conf = ai_config(revision=1, bound="gpt-6.1-sol")
        api.ready = True
        with mock.patch.object(kit_operator, "Api", lambda: api):
            kit_operator.cmd_setup(None)
        self.assertFalse([c for c in api.calls if c[0] in ("POST", "PUT")])

    def test_unselectable_model_leaves_configuration_unchanged(self):
        self.env.write_text("OPENAI_API_KEY=sk-test-not-real\nOPERATOR_MODEL=no-such-model\n")
        api = FakeApi()
        with mock.patch.object(kit_operator, "Api", lambda: api), self.assertRaises(SystemExit):
            kit_operator.cmd_setup(None)
        self.assertFalse([c for c in api.calls if c[0] == "PUT"])

    def test_a_fixed_key_reactivates_the_existing_account(self):
        self.env.write_text("OPENAI_API_KEY=sk-new-not-real\n")
        api = FakeApi(accounts=[{"label": kit_operator.LABEL, "credential_id": "c-existing"}])
        with mock.patch.object(kit_operator, "Api", lambda: api):
            kit_operator.cmd_setup(None)
        self.assertEqual((api.credential_sent, api.key_seen), ("c-existing", "sk-new-not-real"))

    def test_provider_errors_report_the_status_only(self):
        self.env.write_text("OPENAI_API_KEY=sk-test-not-real\n")
        api = FakeApi(setup_error=401)
        with mock.patch.object(kit_operator, "Api", lambda: api), self.assertRaises(SystemExit) as ctx:
            kit_operator.cmd_setup(None)
        self.assertIn("HTTP 401", str(ctx.exception))
        self.assertNotIn("sk-", str(ctx.exception))

    def test_missing_env_file_explains_itself(self):
        with self.assertRaises(SystemExit) as ctx:
            kit_operator.cmd_setup(None)
        self.assertIn("secrets/operator.env", str(ctx.exception))


class DoctorTest(unittest.TestCase):
    def card(self, api):
        with mock.patch.dict("os.environ", {"LYFTDATA_PORT": "3500", "CONFIRMED_HTTP_PORT": "3592"}), \
                mock.patch.object(kit_operator, "ENV", pathlib.Path("/nonexistent/operator.env")):
            return doctor.card(api)

    def test_card_shows_ports_licence_workers_and_overlays(self):
        text = self.card(FakeApi())
        self.assertIn("http://127.0.0.1:3500", text)
        self.assertIn("POST http://127.0.0.1:3592/orders", text)
        self.assertIn("Community+", text)
        self.assertIn("not in this edition: audit-logs, data-awareness", text)
        self.assertIn("Built-In Worker: Connected, running", text)
        self.assertIn("#3 kit-cd4-public (kit-cd4-public@3): 14 ready, 0 drift", text)
        self.assertIn("#9 sentinel-overlay-cd4 (sentinel-overlay-cd4@2): 14 ready, 0 drift  [overlay", text)
        self.assertIn("#11 kit-ambient-firewall (kit-ambient-firewall@2): 14 ready, 0 drift  [overlay", text)
        self.assertIn("#12 my-pipeline (my-pipeline@1): 14 ready, 0 drift  [not kit-owned", text)
        self.assertIn("#3 kit-cd4-public (kit-cd4-public@3): 14 ready, 0 drift\n", text)
        self.assertIn("off. To enable: put OPENAI_API_KEY", text)
        self.assertIn("Metrics:\n  fresh", text)

    def test_recent_metrics_give_up_is_flagged_with_the_fix(self):
        self.assertIn("STALLED", self.card(FakeApi(stall_age_s=120)))
        self.assertIn("./kit restart", self.card(FakeApi(stall_age_s=120)))
        self.assertNotIn("STALLED", self.card(FakeApi(stall_age_s=3600)))

    def test_malformed_log_rows_never_raise_or_false_alarm(self):
        rows = [{"msg": None, "identity": {"timestamp": None}},
                {"msg": "capacity_retry_giveup", "identity": {"timestamp": "not-a-time"}},
                {"msg": "observability transport evidence at or above 80%: charged_rows=0/0",
                 "identity": {"timestamp": datetime.now(timezone.utc).isoformat()}}]
        text = self.card(FakeApi(raw_logs=rows))
        self.assertNotIn("STALLED", text)                       # an unreadable timestamp counts as old
        self.assertIn("UNDER PRESSURE: per-job counters lag", text)   # 0/0 budget: no share, no crash

    def test_evidence_budget_pressure_is_flagged_before_the_give_up(self):
        text = self.card(FakeApi(pressure_age_s=60))
        self.assertIn("UNDER PRESSURE (82% of the evidence budget)", text)
        self.assertIn("STALLED", self.card(FakeApi(pressure_age_s=60, stall_age_s=30)))   # give-up wins

    def test_a_failing_section_degrades_to_one_line(self):
        api = FakeApi()
        original = api.get

        def get(route):
            if route == "/api/deployments":
                raise ApiError("GET", route, 403, '{"error":"needs a signed licence"}')
            return original(route)
        api.get = get
        text = self.card(api)
        self.assertIn("Deployments:\n  unavailable here (HTTP 403 on GET /api/deployments)", text)
        self.assertNotIn("needs a signed licence", text)          # bodies are not echoed


class McpConfigTest(unittest.TestCase):
    def test_snippets_carry_the_kit_path_project_and_tier(self):
        out = kit_mcp.render("lyftdata-demo-kit-c", True, "all", "lyftdata-kit")
        kit = str(kit_mcp.ROOT / "kit")
        self.assertIn(f"claude mcp add lyftdata-kit --env COMPOSE_PROJECT_NAME=lyftdata-demo-kit-c -- {kit} mcp --write",
                      out)
        self.assertIn('[mcp_servers.lyftdata-kit]', out)
        self.assertIn('args = ["mcp", "--write"]', out)
        generic = json.loads(out.split("# T3 Code and other MCP clients (command, args, env)\n", 1)[1])
        self.assertEqual(generic["mcpServers"]["lyftdata-kit"],
                         {"command": kit, "args": ["mcp", "--write"], "env": {"COMPOSE_PROJECT_NAME": "lyftdata-demo-kit-c"}})

    def test_json_client_prints_valid_json_only(self):
        self.assertIn("mcpServers", json.loads(kit_mcp.render("p", False, "json", "lyftdata-kit")))
        self.assertIn("startup_timeout_sec = 30", kit_mcp.render("p", False, "codex", "lyftdata-kit"))

    def test_read_only_is_the_default(self):
        out = kit_mcp.render("p", False, "codex", "lyftdata-kit")
        self.assertIn('args = ["mcp"]', out)
        self.assertNotIn("--write", out)


if __name__ == "__main__":
    unittest.main()
