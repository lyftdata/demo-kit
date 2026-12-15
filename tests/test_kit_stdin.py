"""./kit activate: the licence probe must not consume the caller's stdin before activation reads it.

`docker compose run -T` still attaches stdin, so a probe container could read a piped licence or token. This runs the
kit's own `licensed` function with a `tools` stand-in that reads all of its stdin, as such a container would.
"""
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def function_source(name):
    lines, out, inside = (ROOT / "kit").read_text().splitlines(), [], False
    for line in lines:
        if line.startswith(f"{name}() {{"):
            inside = True
        if inside:
            out.append(line)
            if line == "}":
                break
    return "\n".join(out)


class LicenceProbeStdinTest(unittest.TestCase):
    def run_probe(self, tools_rc):
        script = "\n".join([
            "set -euo pipefail",
            f"tools() {{ cat >/dev/null; return {tools_rc}; }}   # reads everything it is given, like the container",
            function_source("licensed"),
            "licensed || true",
            "cat   # what activation would read next",
        ])
        return subprocess.run(["bash", "-c", script], input="licence-sentinel\n", capture_output=True, text=True,
                              timeout=30)

    def test_piped_input_survives_the_probe(self):
        for rc in (0, 1):
            result = self.run_probe(rc)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "licence-sentinel\n")

    def test_probe_failure_other_than_unlicensed_stops(self):
        self.assertEqual(self.run_probe(2).returncode, 2)


if __name__ == "__main__":
    unittest.main()
