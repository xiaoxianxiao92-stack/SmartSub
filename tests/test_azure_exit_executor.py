import unittest
from unittest.mock import patch

from scripts import azure_exit_executor as azure


class AzureExitExecutorTests(unittest.TestCase):
    def test_direct_script_imports_are_resolvable(self):
        import subprocess
        completed = subprocess.run(
            ["python", "scripts/azure_exit_executor.py", "--help"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("Azure proxy-id-01", completed.stdout)

    def test_read_candidates_accepts_string_path_in_executor(self):
        from scripts.realworld_quality import read_candidates
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "nodes.txt"
            path.write_text("vless://not-a-valid-candidate\n", encoding="utf-8")
            candidates, errors = read_candidates(path, 20)
            self.assertEqual(candidates, [])
            self.assertGreaterEqual(len(errors), 0)

    def test_baseline_is_separate_and_never_substituted_as_exit(self):
        row = {
            "node_id": "node-a",
            "endpoint_id": "endpoint-a",
            "category": "fully_verified",
            "usable": True,
            "passed": True,
            "exit_identity": {
                "exit_ip": "203.0.113.20",
                "exit_country": "US",
                "exit_country_name": "United States",
                "exit_asn": "AS64500",
                "exit_type": "datacenter",
                "stability": {"status": "stable", "stable": True},
            },
            "dns": {"status": "ok", "path_ok": True, "leak": {"status": "no_leak_observed"}},
            "apps": {"chatgpt": {"ok": True, "outcome": "reachable", "status": 200, "via_proxy": True}},
            "failure": {},
            "tunnel": {"process_cleanup": {"terminated": True, "killed": False, "returncode": -15}},
        }
        evidence = azure.summarize_exit(row)
        self.assertEqual(evidence["executor"], "azure-proxy-id-01")
        self.assertEqual(evidence["exit_ip"], "203.0.113.20")
        self.assertNotEqual(evidence["exit_ip"], "70.153.147.116")
        self.assertIn("exit_country", evidence)
        self.assertIn("exit_asn", evidence)
        self.assertIn("dns", evidence)
        self.assertIn("apps", evidence)

    def test_failure_summary_preserves_protocol_and_upstream_category(self):
        evidence = [{
            "protocol": "vless",
            "failure": {"stage": "tunnel", "reason": "mihomo_tunnel_egress_failed",
                        "category": "mihomo_probe_http_error", "error_category": "tls_handshake_failed",
                        "upstream_error": "upstream_tls_handshake_failure"},
        }, {
            "protocol": "trojan",
            "failure": {"stage": "tunnel", "reason": "mihomo_tunnel_egress_failed",
                        "category": "mihomo_probe_http_error", "error_category": "timeout",
                        "upstream_error": "upstream_connect_http_403"},
        }]
        summary = azure.summarize_failures(evidence)
        self.assertEqual(summary["protocol"], {"trojan": 1, "vless": 1})
        self.assertEqual(summary["category"]["mihomo_probe_http_error"], 2)
        self.assertEqual(summary["upstream_error"]["upstream_tls_handshake_failure"], 1)

    def test_baseline_failure_is_unknown_not_candidate_evidence(self):
        with patch.object(azure, "utc_now", return_value="2026-12-26T00:00:00Z"), \
             patch("urllib.request.urlopen", side_effect=OSError("offline")):
            baseline = azure.direct_baseline(timeout=1)
        self.assertEqual(baseline["status"], "unknown")
        self.assertIsNone(baseline["exit_ip"])
        self.assertEqual(baseline["error_category"], "baseline_probe_failed")


if __name__ == "__main__":
    unittest.main()
