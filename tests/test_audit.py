"""./kit audit: the audit_chain parser keeps only the current Server session, and the link check catches tampering.

Runs on the host with no Docker: python3 -I -m unittest discover -s tests
"""
import hashlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import audit  # noqa: E402


def chain_rows(messages, start_hash=audit.ZERO):
    """Log rows (newest first, as the API returns them) for a well-linked chain."""
    rows, prev = [], start_hash
    for seq, msg in enumerate(messages):
        h = hashlib.sha256(f"{prev}{seq}{msg}".encode()).hexdigest()
        rows.append({"msg": f"audit_chain sequence={seq} previous_hash={prev} hash={h} level=INFO message={msg}",
                     "identity": {"timestamp": f"t{seq}"}})
        prev = h
    return list(reversed(rows))


class AuditChainTest(unittest.TestCase):
    def test_current_session_only_and_links_hold(self):
        old = chain_rows([f"old event {i}" for i in range(6)])          # a previous Server session
        new = chain_rows(["user=admin successful login", "deployment applied", "user=admin logout"])
        rows = new + [{"msg": "unrelated log line"}] + old               # newest first
        chain = audit.current_run(rows)
        self.assertEqual([r["sequence"] for r in chain], [0, 1, 2])
        self.assertTrue(chain[0]["message"].startswith("user=admin"))
        result = audit.check_links(chain)
        self.assertEqual((result["records"], result["links"], result["broken"], result["gaps"]), (3, 2, [], []))
        self.assertTrue(result["starts_at_zero"])

    def test_tampered_or_missing_records_are_reported(self):
        chain = audit.current_run(chain_rows([f"event {i}" for i in range(5)]))
        chain[3]["previous_hash"] = "f" * 64                             # tampered link
        result = audit.check_links(chain)
        self.assertEqual(result["broken"], [3])
        gapped = audit.current_run(chain_rows([f"event {i}" for i in range(5)]))
        del gapped[2]
        result = audit.check_links(gapped)
        self.assertEqual(result["gaps"], ["1 -> 3"])
        self.assertEqual(result["broken"], [3])

    def test_no_chain_without_forwarding(self):
        self.assertEqual(audit.current_run([{"msg": "server started"}]), [])


if __name__ == "__main__":
    unittest.main()
