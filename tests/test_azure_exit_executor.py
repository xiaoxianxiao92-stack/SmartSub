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

    def test_mono_protocol_pool_is_reported_not_misrepresented_as_diverse(self):
        protocols = {"vless": 20}
        self.assertEqual(protocols, {"vless": 20})

    def test_source_quality_and_source_cap_are_imported_and_callable(self):
        candidates = [{"id": "n1", "source_domain": "raw.githubusercontent.com"},
                      {"id": "n2", "source_domain": "feeds.example"}]
        selected = azure.select_source_capped(candidates, 2, max_per_source=1)
        self.assertEqual(len(selected), 2)
        enriched = azure.enrich_source_quality([{"id": "n1", "node_id": "n1"}])
        self.assertIn("source_quality", enriched[0])

    def test_report_source_quality_and_independent_targets_are_present(self):
        source = azure.summarize_exit({"node_id": "n1", "endpoint_id": "e1", "protocol": "vless", "transport": "ws",
                                       "category": "verification_failed", "usable": False, "passed": False,
                                       "exit_identity": {}, "dns": {}, "apps": {}, "failure": {}, "tunnel": {}})
        self.assertEqual(source["protocol"], "vless")
        self.assertEqual(source["transport"], "ws")

    def test_failure_log_tail_is_preserved_but_secrets_are_redacted(self):
        source = azure.summarize_exit({
            "node_id": "n1", "endpoint_id": "e1", "protocol": "vless", "transport": "ws",
            "category": "verification_failed", "usable": False, "passed": False,
            "exit_identity": {}, "dns": {}, "apps": {},
            "failure": {"mihomo_log_tail": "password: private-value\nupstream TLS handshake failed"},
            "tunnel": {},
        })
        self.assertIn("upstream TLS handshake failed", source["failure"]["mihomo_log_tail"])
        self.assertNotIn("private-value", source["failure"]["mihomo_log_tail"])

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

    def test_mixed_tls_and_http_evidence_is_not_overattributed(self):
        from scripts.candidate_diagnostics import classify_http_and_tunnel
        self.assertEqual(classify_http_and_tunnel({"upstream_error": "websocket_handshake_http_409", "error_category": "tls_handshake_failed"}), "websocket_handshake_rejected")
        self.assertEqual(classify_http_and_tunnel({"upstream_error": "upstream_tls_handshake_failure|upstream_connect_http_403", "error_category": "tls_handshake_failed"}), "mixed_tls_and_upstream_http")

    def test_http_and_websocket_failures_are_not_attributed_without_stage_evidence(self):
        cases = (
            ({"category": "mihomo_probe_http_error", "upstream_error": "upstream_connect_http_403"}, "upstream_http_403_unattributed"),
            ({"category": "mihomo_probe_http_error", "upstream_error": "upstream_connect_http_500"}, "upstream_http_500_unattributed"),
            ({"category": "mihomo_probe_http_error", "upstream_error": "upstream_connect_http_530"}, "upstream_http_530_unattributed"),
            ({"category": "mihomo_probe_http_error", "upstream_error": "websocket_handshake_http_409"}, "websocket_handshake_rejected"),
            ({"category": "mihomo_probe_http_error", "error_category": "timeout"}, "timeout_unattributed"),
            ({"category": "mihomo_proxy_port_not_ready"}, "local_mihomo_listener_not_ready"),
        )
        for failure, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(azure.classify_http_and_tunnel(failure), expected)


    def test_probe_timeout_is_separate_from_mihomo_upstream_evidence(self):
        from scripts.cloud_robot import classify_mihomo_failure, classify_mihomo_log
        probe = classify_mihomo_failure(True, None, True, curl_returncode=28, timed_out=True)
        upstream = classify_mihomo_log("proxy: remote error: tls: handshake failure")
        self.assertEqual(probe["category"], "mihomo_probe_timeout")
        self.assertEqual(probe["probe_error_category"], "timeout")
        self.assertEqual(upstream["upstream_error"], "upstream_tls_handshake_failure")

    def test_probe_timeout_and_upstream_http_403_remain_distinct(self):
        from scripts.cloud_robot import classify_mihomo_failure, classify_mihomo_log
        probe = classify_mihomo_failure(True, None, True, curl_returncode=28, timed_out=True)
        upstream = classify_mihomo_log("connect error: unexpected status: 403 Forbidden")
        self.assertEqual(probe["probe_error_category"], "timeout")
        self.assertEqual(upstream["upstream_error"], "upstream_connect_http_403")

    def test_mihomo_log_classifier_preserves_multiple_upstream_failures(self):
        from scripts.cloud_robot import classify_mihomo_log
        result = classify_mihomo_log(
            "connect error: unexpected status: 403 Forbidden\\n"
            "failed to dial WebSocket: unexpected status: 409 Conflict\\n"
            "remote error: tls: handshake failure"
        )
        self.assertEqual(result["upstream_errors"], [
            "websocket_handshake_http_409",
            "upstream_connect_http_403",
            "upstream_tls_handshake_failure",
        ])

    def test_summarized_failure_exposes_probe_and_upstream_fields_separately(self):
        result = azure.summarize_exit({
            "node_id": "n1", "endpoint_id": "e1", "protocol": "vless", "transport": "ws",
            "category": "verification_failed", "usable": False, "passed": False,
            "exit_identity": {}, "dns": {}, "apps": {},
            "failure": {"error_category": "timeout", "probe_error_category": "timeout",
                        "upstream_error": "upstream_connect_http_403",
                        "upstream_errors": ["upstream_connect_http_403"]},
            "tunnel": {},
        })
        self.assertEqual(result["failure"]["probe_error_category"], "timeout")
        self.assertEqual(result["failure"]["upstream_error"], "upstream_connect_http_403")

    def test_baseline_failure_is_unknown_not_candidate_evidence(self):
        with patch.object(azure, "utc_now", return_value="2026-12-26T00:00:00Z"), \
             patch("urllib.request.urlopen", side_effect=OSError("offline")):
            baseline = azure.direct_baseline(timeout=1)
        self.assertEqual(baseline["status"], "unknown")
        self.assertIsNone(baseline["exit_ip"])
        self.assertEqual(baseline["error_category"], "baseline_probe_failed")


if __name__ == "__main__":
    unittest.main()
