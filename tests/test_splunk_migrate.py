"""Unit tests for the Splunk -> LyftData -> Axiom -> Axiom Portal migration tool.

Runs on the host with zero Docker and zero third-party packages:
    python3 -I -B -m unittest discover -s tests
"""
import json
import pathlib
import tempfile
import unittest
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

from splunk_migrate import cli  # noqa: E402
from splunk_migrate.conf_parser import load_splunk_etc, parse_conf_text  # noqa: E402
from splunk_migrate.generator import GenerateOptions, generate_bundle, splunk_strftime_to_chrono  # noqa: E402
from splunk_migrate.model import (  # noqa: E402
    analyze_bundle,
    collect_winlog_filter_values,
    normalize_axiom_dataset,
    parse_sedcmd,
    parse_splunk_duration_secs,
)
from splunk_migrate.sample_logs import (  # noqa: E402
    NGINX_EXPECTED,
    NGINX_LINES,
    PANOS_EXPECTED,
    PANOS_LINES,
)
from splunk_migrate.verifier import verify_bundle  # noqa: E402

SAMPLE_ETC = REPO_ROOT / "fixtures" / "splunk-enterprise-sample" / "etc"


class ConfParserTest(unittest.TestCase):
    def test_parses_comments_continuations_and_stanzas(self):
        text = """
# comment
; semicolon comment
[monitor:///var/log/app/*.log]
index = app_prod
blacklist = \\.(gz|bz2)$\\
|\\.tmp$
disabled = 0
"""
        parsed = parse_conf_text(text)
        entries = dict((k, v) for k, v, _ in parsed["monitor:///var/log/app/*.log"])
        self.assertEqual(entries["index"], "app_prod")
        self.assertEqual(entries["blacklist"], r"\.(gz|bz2)$|\.tmp$")
        self.assertEqual(entries["disabled"], "0")

    def test_local_overrides_default_in_sample_fixture(self):
        bundle = load_splunk_etc(SAMPLE_ETC)
        nginx_inputs = bundle.inputs_by_scope["deployment-app:TA_linux_nginx"]
        access = nginx_inputs["monitor:///var/log/nginx/access.log"]
        # default/ had web_default + 14d; local/ overrides to web_prod + 7d while keeping initCrcLength=512
        self.assertEqual(access.get("index"), "web_prod")
        self.assertEqual(access.get("ignoreOlderThan"), "7d")
        self.assertEqual(access.get("initCrcLength"), "512")


class HelpersTest(unittest.TestCase):
    def test_duration_parsing(self):
        self.assertEqual(parse_splunk_duration_secs("7d"), 604800)
        self.assertEqual(parse_splunk_duration_secs("24h"), 86400)
        self.assertEqual(parse_splunk_duration_secs("300"), 300)
        self.assertIsNone(parse_splunk_duration_secs("*/5 * * * *"))

    def test_sedcmd_parsing(self):
        parsed = parse_sedcmd(r"s/\b\d{4}-\d{4}\b/XXXX-XXXX/g")
        self.assertEqual(parsed["pattern"], r"\b\d{4}-\d{4}\b")
        self.assertEqual(parsed["replacement"], "XXXX-XXXX")
        self.assertEqual(parsed["flags"], "g")

    def test_strftime_to_chrono(self):
        self.assertEqual(splunk_strftime_to_chrono("%Y-%m-%d %H:%M:%S,%3N"), "%Y-%m-%d %H:%M:%S,%3f")
        self.assertEqual(splunk_strftime_to_chrono("%Y-%m-%dT%H:%M:%S.%6N%z"), "%Y-%m-%dT%H:%M:%S.%6f%z")

    def test_axiom_dataset_naming(self):
        # Axiom allows ASCII letters, digits, -, _, and . (not leading/trailing punctuation)
        self.assertEqual(normalize_axiom_dataset("web_prod"), ("web_prod", False, None))
        ds, remapped, reason = normalize_axiom_dataset("_internal")
        self.assertEqual(ds, "internal")
        self.assertTrue(remapped)
        self.assertIsNotNone(reason)


class SampleEnterpriseMigrationTest(unittest.TestCase):
    def setUp(self):
        self.bundle = load_splunk_etc(SAMPLE_ETC)
        self.plan = analyze_bundle(self.bundle, repo_root=REPO_ROOT)

    def test_serverclasses_and_outputs_resolved(self):
        names = [s.name for s in self.plan.serverclasses]
        self.assertEqual(names, ["linux_web_tier", "network_syslog_hf", "windows_domain_controllers"])
        web = next(s for s in self.plan.serverclasses if s.name == "linux_web_tier")
        self.assertEqual(web.group_name, "splunk-linux-web-tier")
        self.assertEqual(web.apps, ["TA_linux_nginx"])
        self.assertEqual(web.blacklists, ["web-canary-*.example"])

        self.assertEqual(len(self.plan.outputs), 1)
        self.assertTrue(self.plan.outputs[0].is_default)
        self.assertEqual(self.plan.outputs[0].servers, ["splunk-idx-01.example:9997", "splunk-idx-02.example:9997"])

    def test_readiness_classification_and_search_time_split(self):
        counts = self.plan.counts()
        # Enabled inputs:
        #   Green: nginx access, nginx error, journald, WinEventLog Security, WinEventLog System,
        #          panos udp/514, app http HEC (7)
        #   Amber: panos script:// (path check), java monitor:// (SHOULD_LINEMERGE=true) (2)
        #   Red:   perfmon://CPU, splunktcp://9997 (2)
        self.assertEqual(counts["green"], 7)
        self.assertEqual(counts["amber"], 2)
        self.assertEqual(counts["red"], 2)
        self.assertEqual(counts["datasets"], 5)

        st_keys = {o.key for o in self.plan.search_time_objects}
        self.assertTrue({"EXTRACT-http_fields", "LOOKUP-http_status", "FIELDALIAS-src", "REPORT-pan_csv", "EVAL-vendor_product"} <= st_keys)

    def test_generate_and_verify_axiom_ingest_with_dual_ship_and_ocsf(self):
        with tempfile.TemporaryDirectory() as tmp:
            opts = GenerateOptions(output_mode="axiom-ingest", dual_ship_splunk=True, archive_s3=True, ocsf=True)
            manifest = generate_bundle(self.plan, tmp, opts)
            ver = verify_bundle(tmp, repo_root=REPO_ROOT)
            self.assertTrue(ver["passed"], ver["errors"])
            self.assertEqual(ver["errors"], [])
            self.assertEqual(ver["warnings"], [])
            self.assertEqual(ver["jobs_checked"], 9)  # 7 green + 2 amber; 2 red skipped
            self.assertEqual(len(manifest["workflows"]), 9)

            root = pathlib.Path(tmp)
            # 1. Nginx access job checks: files max-line-size > 1024, ignore-older-than=7d, crc=512,
            #    nullQueue filter, declarative SEDCMD extract, time parse, http-post Axiom (zero JS!)
            nginx_job = next(j for j in manifest["jobs"] if "nginx-access" in j["job_name"])
            nginx_doc = json.loads((root / nginx_job["json"]).read_text(encoding="utf-8"))
            self.assertEqual(nginx_doc["input"]["files"]["max-line-size"], 65536)
            self.assertEqual(nginx_doc["input"]["files"]["ignore-older-than"], 604800)
            self.assertEqual(nginx_doc["input"]["files"]["fingerprinting"]["checksum"]["fingerprint-bytes"], 512)
            action_kinds = [next(iter(a)) for a in nginx_doc["actions"]]
            self.assertIn("filter", action_kinds)
            self.assertIn("extract", action_kinds)
            self.assertNotIn("java-script", action_kinds)
            self.assertIn("time", action_kinds)
            sed_act = next(a["extract"] for a in nginx_doc["actions"] if "extract" in a and a["extract"].get("output-pattern") == "[REDACTED_EMAIL]")
            self.assertEqual(sed_act["output-pattern"], "[REDACTED_EMAIL]")
            self.assertEqual(sed_act["output-field"], "_raw")
            tz_norm = next(a["extract"] for a in nginx_doc["actions"] if "extract" in a and a["extract"].get("output-pattern") == "$1:$2")
            self.assertEqual(tz_norm["input-field"], "_splunk_ts_raw")
            nginx_time = next(a["time"] for a in nginx_doc["actions"] if "time" in a)
            self.assertEqual(nginx_time["input-format"], "%d/%b/%Y:%H:%M:%S %:z")
            self.assertIn("http-post", nginx_doc["output"])
            self.assertIn("/v1/datasets/web_prod/ingest", nginx_doc["output"]["http-post"]["url"])

            # 2. PAN-OS syslog job dynamically routes THREAT -> net_firewall_threat, so it upgrades to Axiom HEC
            pan_job = next(j for j in manifest["jobs"] if "udp-514" in j["job_name"])
            pan_doc = json.loads((root / pan_job["json"]).read_text(encoding="utf-8"))
            self.assertIn("syslog", pan_doc["input"])
            self.assertIn("splunk-hec", pan_doc["output"])
            self.assertTrue(pan_doc["output"]["splunk-hec"]["disable-preflight"])
            self.assertEqual(pan_doc["output"]["splunk-hec"]["index"], {"index-field": "index"})

            # 3. Windows Security Event Log gets synthesized XPath query and OCSF->CIM dataset annotation
            win_sec = next(j for j in manifest["jobs"] if "wineventlog-security" in j["job_name"])
            win_doc = json.loads((root / win_sec["json"]).read_text(encoding="utf-8"))
            self.assertEqual(win_doc["input"]["windows-event-log"]["channel"], "Security")
            self.assertIn("EventID=4624", win_doc["input"]["windows-event-log"]["query"])

            datasets_doc = json.loads((root / "axiom" / "datasets.json").read_text(encoding="utf-8"))
            win_ds = next(d for d in datasets_doc["datasets"] if d["splunk_index"] == "win_security")
            self.assertEqual(win_ds["ocsf_cim_virtual_index"], "cim_win_security")

            # 4. Java stacktrace job converts %3N -> %3f
            java_job = next(j for j in manifest["jobs"] if "service-log" in j["job_name"])
            java_doc = json.loads((root / java_job["json"]).read_text(encoding="utf-8"))
            time_act = next(a["time"] for a in java_doc["actions"] if "time" in a)
            self.assertEqual(time_act["input-format"], "%Y-%m-%d %H:%M:%S,%3f")

    def test_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            opts = GenerateOptions(output_mode="mock-siem", dual_ship_splunk=False, ocsf=False)
            generate_bundle(self.plan, a, opts)
            generate_bundle(self.plan, b, opts)
            for rel in ("REPORT.md", "report.json", "axiom/datasets.json", "placement/groups.json"):
                self.assertEqual(
                    (pathlib.Path(a) / rel).read_text(encoding="utf-8"),
                    (pathlib.Path(b) / rel).read_text(encoding="utf-8"),
                    rel,
                )

    def test_verifier_catches_hardcoded_secret_and_bad_hec(self):
        with tempfile.TemporaryDirectory() as tmp:
            generate_bundle(self.plan, tmp, GenerateOptions(output_mode="axiom-hec"))
            root = pathlib.Path(tmp)
            first_job = sorted((root / "jobs").glob("*.json"))[0]
            doc = json.loads(first_job.read_text(encoding="utf-8"))
            doc["output"]["splunk-hec"]["hec-token"]["hec-token-value"] = "xaat-not-a-placeholder-secret"
            doc["output"]["splunk-hec"]["disable-preflight"] = False
            first_job.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            ver = verify_bundle(tmp, repo_root=REPO_ROOT)
            self.assertFalse(ver["passed"])
            self.assertTrue(any("secret" in e.lower() or "placeholder" in e.lower() for e in ver["errors"]))
            self.assertTrue(any("disable-preflight" in w for w in ver["warnings"]))

    def test_cli_demo_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = cli.main(["demo", "--out", tmp, "--dual-ship", "--ocsf"])
            self.assertEqual(rc, 0)
            rc_v = cli.main(["verify", tmp])
            self.assertEqual(rc_v, 0)

    def test_sample_log_corpora_match_generated_regexes(self):
        import re

        with tempfile.TemporaryDirectory() as tmp:
            manifest = generate_bundle(self.plan, tmp, GenerateOptions(output_mode="axiom-ingest", ocsf=True))
            root = pathlib.Path(tmp)

            nginx_job = next(j for j in manifest["jobs"] if "nginx-access" in j["job_name"])
            nginx_doc = json.loads((root / nginx_job["json"]).read_text(encoding="utf-8"))
            drop_re = re.compile(next(a["filter"]["how"]["exclude"]["_raw"] for a in nginx_doc["actions"] if "filter" in a))
            kept_nginx = [line for line in NGINX_LINES if not drop_re.search(line)]
            self.assertEqual(len(kept_nginx), NGINX_EXPECTED["expected_kept"])

            sed_act = next(a["extract"] for a in nginx_doc["actions"] if "extract" in a and a["extract"].get("output-pattern") == "[REDACTED_EMAIL]")
            sed_re = re.compile(sed_act["pattern"])
            masked = [sed_re.sub(sed_act["output-pattern"], line) for line in kept_nginx]
            self.assertEqual(sum("[REDACTED_EMAIL]" in m for m in masked), NGINX_EXPECTED["expected_masked_emails"])
            for bad in NGINX_EXPECTED["forbidden_email_substrings"]:
                self.assertFalse(any(bad in m for m in masked))

            pan_job = next(j for j in manifest["jobs"] if "udp-514" in j["job_name"])
            pan_doc = json.loads((root / pan_job["json"]).read_text(encoding="utf-8"))
            pan_drop = re.compile(next(a["filter"]["how"]["exclude"]["_raw"] for a in pan_doc["actions"] if "filter" in a))
            kept_pan = [line for line in PANOS_LINES if not pan_drop.search(line)]
            self.assertEqual(len(kept_pan), PANOS_EXPECTED["expected_kept"])
            self.assertEqual(sum(",THREAT," in line for line in kept_pan), PANOS_EXPECTED["expected_threat_index_count"])

    def test_real_world_ta_patterns_source_stanza_and_numbered_winlog(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = pathlib.Path(tmp) / "apps" / "TA_custom" / "local"
            app.mkdir(parents=True)
            (app / "inputs.conf").write_text(
                "[WinEventLog://Security]\n"
                "index = win_sec\n"
                "sourcetype = WinEventLog:Security\n"
                "renderXml = true\n"
                "whitelist1 = 4624,4625\n"
                "whitelist2 = 4688\n"
                "[monitor:///var/log/custom/app.log]\n"
                "index = custom_app\n"
                "sourcetype = custom:app\n"
                "crcSalt = <SOURCE>\n",
                encoding="utf-8",
            )
            (app / "props.conf").write_text(
                "[source::/var/log/custom/...]\n"
                "SEDCMD-mask = s|secret=[A-Za-z0-9]+|secret=REDACTED|g\n",
                encoding="utf-8",
            )
            bundle = load_splunk_etc(tmp)
            plan = analyze_bundle(bundle, repo_root=REPO_ROOT)
            win = next(i for i in plan.inputs if i.kind == "WinEventLog")
            self.assertEqual(collect_winlog_filter_values(win.raw_settings, "whitelist"), "4624,4625,4688")
            self.assertTrue(any("renderXml" in n for n in win.notes))

            mon = next(i for i in plan.inputs if i.kind == "monitor")
            self.assertTrue(any(r.kind == "sedcmd" for r in mon.index_time_rules))
            self.assertTrue(any("crcSalt" in n for n in mon.notes))


if __name__ == "__main__":
    unittest.main()
