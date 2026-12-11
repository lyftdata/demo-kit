"""edge-lite: the edge-worker service is opt-in (profile edge), reads its secret only from a 0600 env file, and its
volumes are on the reset allowlist. Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class EdgeLiteTest(unittest.TestCase):
    def test_edge_worker_is_opt_in_and_reads_its_secret_from_the_env_file(self):
        compose = (ROOT / "compose.yaml").read_text()
        start = compose.index("\n  edge-worker:")
        block = compose[start:compose.index("\n  record-store:", start)]
        self.assertIn("profiles: [edge]", block)
        self.assertIn('"run", "worker"', block)
        self.assertIn("path: ./secrets/edge-worker.env", block)
        self.assertIn("required: false", block)
        self.assertNotIn("AUTO_ENROLLMENT_KEY", block)      # never in compose itself
        self.assertIn("edge-worker-data: {}", compose)

    def test_kit_keeps_the_secret_in_secrets_and_resets_its_volumes(self):
        kit = (ROOT / "kit").read_text()
        self.assertIn("EDGE_ENROL_FILE=secrets/edge-enrollment-secret", kit)
        volumes = re.search(r"KIT_VOLUMES=\(([^)]*)\)", kit).group(1).split()
        self.assertIn("edge-worker-data", volumes)
        self.assertIn("edge-reenrol-scratch", volumes)
        self.assertIn("chmod 600 secrets/edge-worker.env", kit)
        self.assertNotRegex(kit, r'say .*\$\(cat "\$EDGE_ENROL_FILE"\)')   # the value is never echoed


if __name__ == "__main__":
    unittest.main()
