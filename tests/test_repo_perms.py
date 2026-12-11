"""scripts/repo_read_perms.py: a clone made under umask 077 becomes readable by the kit's containers, while secrets/
stays owner-only. Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import importlib.util
import os
import pathlib
import stat
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("repo_read_perms", ROOT / "scripts/repo_read_perms.py")
perms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perms)


class RepoReadPermsTest(unittest.TestCase):
    def test_umask_077_clone_becomes_readable_but_secrets_do_not(self):
        old = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp) / "kit"
                (root / "catalog").mkdir(parents=True)
                (root / "catalog/demo-bundle.json").write_text("{}")
                (root / "secrets").mkdir()
                (root / "secrets/admin-password").write_text("x")
                (root / ".git").mkdir()
                self.assertEqual(stat.S_IMODE((root / "catalog/demo-bundle.json").stat().st_mode), 0o600)
                changed = perms.fix(str(root))
                self.assertGreaterEqual(changed, 2)
                self.assertEqual(stat.S_IMODE((root / "catalog").stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE((root / "catalog/demo-bundle.json").stat().st_mode), 0o644)
                self.assertEqual(stat.S_IMODE((root / "secrets").stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((root / "secrets/admin-password").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((root / ".git").stat().st_mode), 0o700)
                self.assertEqual(perms.fix(str(root)), 0)          # idempotent
        finally:
            os.umask(old)

    def test_kit_up_and_activate_both_run_it(self):
        kit = (ROOT / "kit").read_text()
        body = lambda name: kit[kit.index(name + "() {"):kit.index("\n}\n", kit.index(name + "() {"))]  # noqa: E731
        self.assertIn("scripts/repo_read_perms.py", body("fix_read_perms"))
        self.assertIn("fix_read_perms", body("preflight"))       # ./kit up
        self.assertIn("fix_read_perms", body("cmd_activate"))    # ./kit activate imports the Catalog bundles


if __name__ == "__main__":
    unittest.main()
