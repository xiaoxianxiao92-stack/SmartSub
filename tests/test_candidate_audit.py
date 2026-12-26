import json
import tempfile
import unittest
from pathlib import Path

from scripts.candidate_audit import audit, endpoint_fingerprint


class CandidateAuditTests(unittest.TestCase):
    def test_audit_counts_protocol_transport_duplicate_and_parse(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "nodes.txt"
            path.write_text(
                "vless://11111111-2222-4333-8444-555555555555@example1.com:443?security=tls&type=ws&path=%2F\n"
                "vless://11111111-2222-4333-8444-555555555555@example1.com:443?security=tls&type=ws&path=%2F\n"
                "trojan://password@example2.com:443?security=tls&type=tcp\n"
                "invalid-uri\n",
                encoding="utf-8",
            )
            report = audit(path, 150)
            self.assertEqual(report["protocols"], {"vless": 2, "trojan": 1})
            self.assertEqual(report["unique_endpoint_count"], 2)
            self.assertEqual(report["duplicate_endpoint_groups"], 1)
            self.assertEqual(report["duplicate_extra_count"], 1)
            self.assertEqual(report["parse_errors"], 1)

    def test_endpoint_fingerprint_never_returns_raw_host(self):
        fp = endpoint_fingerprint("vless://uuid@example.com:443?security=tls&type=ws")
        self.assertNotIn("example.com", fp)
        self.assertEqual(len(fp), 64)


if __name__ == "__main__":
    unittest.main()
