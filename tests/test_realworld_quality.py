import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import realworld_quality as rq


def full_result():
    return {
        "id": "node-1", "node_id": "n" * 64, "endpoint_id": "e" * 64,
        "protocol": "vless", "declared_country": "US",
        "entry_identity": {"entry_ip": "203.0.113.1", "is_exit_ip": False},
        "tunnel": {"established": True, "status": "established", "bootstrap_ms": 900,
                   "process_started": True, "local_listener_observed": True},
        "exit_identity": {
            "exit_ip": "198.51.100.20", "exit_country": "US", "exit_asn": "AS64500",
            "exit_type": "unknown", "stability": {"status": "stable", "stable": True},
        },
        "region": {"status": "match", "reason": "declared_equals_measured_exit_country"},
        "dns": {
            "path_ok": True, "status": "ok", "ok": True,
            "doh_via_proxy": {"ok": True, "answer_count": 2, "via_proxy": True},
            "ipv6_dns": {"status": "ok", "A_available": True, "AAAA_available": True},
            "leak": {"status": "no_leak_observed", "leak": False},
        },
        "apps": {name: {"ok": True, "outcome": "reachable", "status": 200}
                 for name, _, _ in rq.APP_PROBES},
        "ip_intel": {"ipv4": {"status": "ok", "exit_ip": "198.51.100.20"},
                     "ipv6": {"status": "unavailable", "exit_ip": "unknown"}},
        "proxy_path": {"key_requests_via_proxy": True,
                       "direct_bypass": {"status": "proxy_rule_enforced", "bypass": False}},
        "evidence": [], "failure": {"stage": "unknown", "reason": "unknown"},
        "budget_exhausted": False,
    }


class LegacyCompatibilityTests(unittest.TestCase):
    def test_five_real_app_targets(self):
        names = [name for name, _, _ in rq.APP_PROBES]
        self.assertEqual(names, ["chatgpt", "gemini", "roblox", "claude_ai", "anthropic"])

    def test_country_sampling_round_robins(self):
        candidates = [
            {"country": "US", "protocol": "vless", "name": "us1"},
            {"country": "US", "protocol": "trojan", "name": "us2"},
            {"country": "DE", "protocol": "vless", "name": "de1"},
            {"country": "JP", "protocol": "ss", "name": "jp1"},
        ]
        selected = rq.select_diverse(candidates, 3)
        self.assertEqual([x["country"] for x in selected], ["US", "US", "DE"])

    def test_source_cap_prevents_one_domain_monopoly(self):
        candidates = [
            {"id": f"n{i}", "source_domain": "raw.githubusercontent.com" if i < 8 else "feed.example"}
            for i in range(10)
        ]
        selected = rq.select_source_capped(candidates, 5, max_per_source=2)
        domains = [item["source_domain"] for item in selected]
        self.assertLessEqual(domains.count("raw.githubusercontent.com"), 2)
        self.assertIn("feed.example", domains)

    def test_unknown_source_does_not_collapse_candidate_pool(self):
        candidates = [{"id": f"n{i}", "source_domain": "unknown"} for i in range(10)]
        selected = rq.select_source_capped(candidates, 10, max_per_source=2)
        self.assertEqual(len(selected), 10)

    def test_missing_source_map_is_explicit_and_keeps_unknown_provenance(self):
        candidates = [{"id": "n1", "node_id": "n1"}]
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.jsonl"
            enriched = rq.enrich_source_quality(candidates, missing)
        self.assertEqual(enriched[0]["source_map_status"], "missing")
        self.assertEqual(enriched[0]["source_domain"], "unknown")
        self.assertEqual(enriched[0]["source_quality"], "unknown")

    def test_source_map_matches_node_fingerprint(self):
        candidates = [{"id": "n1", "node_id": "n1"}]
        with tempfile.TemporaryDirectory() as td:
            source_map = Path(td) / "node_source_map.jsonl"
            source_map.write_text(json.dumps({"node_id": "n1", "source_domain": "Feeds.Example"}) + "\n",
                                  encoding="utf-8")
            enriched = rq.enrich_source_quality(candidates, source_map)
        self.assertEqual(enriched[0]["source_map_status"], "matched")
        self.assertEqual(enriched[0]["source_domain"], "feeds.example")

    def test_protocol_sampling_round_robins_before_filling_one_protocol(self):
        candidates = (
            [{"country": "US", "protocol": "vless", "name": f"v{i}"} for i in range(20)]
            + [{"country": "US", "protocol": "trojan", "name": f"t{i}"} for i in range(4)]
        )
        selected = rq.select_diverse(candidates, 8)
        protocols = [x["protocol"] for x in selected]
        self.assertEqual(protocols[:2], ["trojan", "vless"])
        self.assertLess(protocols.count("vless"), 8)
        self.assertGreaterEqual(protocols.count("trojan"), 1)

    def test_find_ip_nested_summary(self):
        self.assertEqual(rq.find_ip({"data": {"ip": "136.0.7.212"}}), "136.0.7.212")
        self.assertIsNone(rq.find_ip({"ip": "not-an-ip"}))

    def test_ip_summary_is_compact(self):
        data = {"ip": "136.0.7.212", "country_code": "US", "asn": "AS123",
                "secret_token": "must-not-copy", "flags": {"proxy": True}}
        result = rq.summarize_ip(data)
        self.assertEqual(result["ip"], "136.0.7.212")
        self.assertNotIn("secret_token", result)
        self.assertTrue(result["flags"]["proxy"])


class TcpPrescreenTests(unittest.TestCase):
    def test_drops_dead_tcp_and_keeps_live_tcp(self):
        live = {"id": "live", "protocol": "vless",
                "proxy": {"server": "live.example", "port": 443}}
        dead = {"id": "dead", "protocol": "trojan",
                "proxy": {"server": "dead.example", "port": 443}}

        def connect(address, timeout):
            if address[0] == "dead.example":
                raise OSError("connection refused")
            return type("Socket", (), {"__enter__": lambda self: self,
                                       "__exit__": lambda self, *args: None})()

        with patch.object(rq.socket, "create_connection", side_effect=connect):
            kept, stats = rq.prescreen_tcp_candidates([live, dead])
        self.assertEqual([item["id"] for item in kept], ["live"])
        self.assertEqual(stats["dead_dropped"], 1)
        self.assertEqual(stats["alive"], 1)

    def test_udp_hysteria2_is_retained_without_tcp_false_negative(self):
        udp = {"id": "udp", "protocol": "hysteria2",
               "proxy": {"server": "udp.example", "port": 443}}
        with patch.object(rq.socket, "create_connection") as connect:
            kept, stats = rq.prescreen_tcp_candidates([udp])
        self.assertEqual(kept, [udp])
        self.assertEqual(stats["skipped_udp"], 1)
        connect.assert_not_called()


class ExitIdentityTests(unittest.TestCase):
    def test_ipwho_payload_normalizes_country_asn_and_type(self):
        info = rq.parse_exit_provider_payload("ipwho", {
            "ip": "198.51.100.5", "success": True, "country_code": "de",
            "country": "Germany", "connection": {"asn": 64500, "org": "Example",
                                                 "isp": "Example ISP", "type": "hosting"},
        })
        self.assertEqual(info["exit_ip"], "198.51.100.5")
        self.assertEqual(info["country_code"], "DE")
        self.assertEqual(info["asn"], "AS64500")
        self.assertEqual(info["network_type"], "hosting")

    def test_iplogs_nested_payload_and_unknown_country(self):
        info = rq.parse_exit_provider_payload("iplogs", {
            "ip_info": {"ip": "198.51.100.6", "asn": "AS64501", "country_code": ""},
        })
        self.assertEqual(info["exit_ip"], "198.51.100.6")
        self.assertEqual(info["country_code"], "unknown")
        self.assertEqual(info["asn"], "AS64501")

    def test_ipify_payload_leaves_unobserved_fields_unknown(self):
        info = rq.parse_exit_provider_payload("ipify", {"ip": "198.51.100.7"})
        self.assertEqual(info["country_code"], "unknown")
        self.assertEqual(info["asn"], "unknown")

    def test_invalid_payload_is_not_accepted(self):
        self.assertIsNone(rq.parse_exit_provider_payload("ipwho", {"success": False, "ip": "198.51.100.5"}))
        self.assertIsNone(rq.parse_exit_provider_payload("ipify", {"ip": "not-an-ip"}))

    def test_lookup_uses_fallback_provider_and_always_marks_via_proxy(self):
        calls = []

        def fake_get(proxy_url, url, timeout):
            calls.append((proxy_url, url, timeout))
            if "iplogs" in url:
                return {"ok": False, "status": 0, "via_proxy": True, "error_category": "timeout",
                        "error": "timed out"}
            if "ipwho" in url:
                return {"ok": True, "status": 200, "via_proxy": True, "elapsed_ms": 12.0,
                        "payload": {"ip": "198.51.100.8", "success": True, "country_code": "JP",
                                    "country": "Japan", "connection": {"asn": "AS64502", "type": "isp"}}}
            raise AssertionError("should stop after complete provider")

        with patch.object(rq, "http_get_via_proxy", side_effect=fake_get):
            info = rq.lookup_exit_identity_via_proxy("http://127.0.0.1:19000", 3)
        self.assertTrue(info["via_proxy"])
        self.assertEqual(info["exit_ip"], "198.51.100.8")
        self.assertEqual(info["country_code"], "JP")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(call[0] == "http://127.0.0.1:19000" for call in calls))
        self.assertEqual(info["attempts"][0]["error_category"], "timeout")

    def test_ipv4_and_ipv6_exit_probes_are_independent(self):
        calls = []

        def fake_get(proxy_url, url, timeout):
            calls.append(url)
            if "api4" in url or "ipv4" in url:
                return {"ok": True, "status": 200, "via_proxy": True, "payload": {"ip": "198.51.100.44"}}
            return {"ok": False, "status": 0, "via_proxy": True, "error_category": "timeout"}

        with patch.object(rq, "http_get_via_proxy", side_effect=fake_get):
            v4 = rq.probe_exit_family("http://127.0.0.1:19000", 4, 2)
            v6 = rq.probe_exit_family("http://127.0.0.1:19000", 6, 2)
        self.assertEqual(v4["status"], "ok")
        self.assertEqual(v4["exit_ip"], "198.51.100.44")
        self.assertEqual(v6["status"], "unavailable")
        self.assertEqual(v6["exit_ip"], "unknown")
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call.startswith("https://") for call in calls))

    def test_lookup_failure_returns_unknown_not_fake_data(self):
        with patch.object(rq, "http_get_via_proxy",
                          return_value={"ok": False, "status": 0, "via_proxy": True,
                                        "error_category": "timeout", "error": "timeout"}):
            info = rq.lookup_exit_identity_via_proxy("http://127.0.0.1:19000", 1)
        self.assertEqual(info["lookup"], "failed")
        self.assertEqual(info["exit_ip"], "unknown")
        self.assertEqual(info["country_code"], "unknown")

    def test_exit_type_requires_explicit_evidence(self):
        self.assertEqual(rq.classify_exit_type({"org": "Some ISP"})["type"], "unknown")
        self.assertEqual(rq.classify_exit_type({"is_hosting": True})["type"], "datacenter")
        self.assertEqual(rq.classify_exit_type({"type": "residential"})["type"], "residential")
        self.assertEqual(rq.classify_exit_type({"categories": ["cdn"]})["type"], "cdn")
        conflict = rq.classify_exit_type({"is_hosting": True, "type": "residential"})
        self.assertEqual(conflict["type"], "unknown")
        self.assertEqual(conflict["reason"], "conflicting_network_type_evidence")

    def test_region_compare_match_mismatch_and_unknown(self):
        match = rq.evaluate_region("us", "US")
        self.assertEqual(match["status"], "match")
        self.assertEqual(match["declared_source"], "node_label_hint")
        self.assertEqual(match["actual_source"], "tunnel_exit_ip_intel")
        mismatch = rq.evaluate_region("US", "DE")
        self.assertEqual(mismatch["status"], "mismatch")
        self.assertFalse(mismatch["match"])
        unknown_declared = rq.evaluate_region("UNK", "US")
        self.assertEqual(unknown_declared["status"], "unknown")
        self.assertEqual(unknown_declared["declared_country"], "unknown")
        unknown_actual = rq.evaluate_region("US", "unknown")
        self.assertEqual(unknown_actual["status"], "unknown")
        self.assertIsNone(unknown_actual["match"])


class DnsAndPathTests(unittest.TestCase):
    def test_dns_leak_suspected_when_same_resolver_echo(self):
        result = rq.evaluate_dns_leak(["198.51.100.53"], ["198.51.100.53"])
        self.assertEqual(result["status"], "leak_suspected")
        self.assertTrue(result["leak"])
        self.assertEqual(result["shared_resolvers"], ["198.51.100.53"])

    def test_dns_no_leak_only_when_both_paths_observed_and_differ(self):
        result = rq.evaluate_dns_leak(["198.51.100.53"], ["203.0.113.53"])
        self.assertEqual(result["status"], "no_leak_observed")
        self.assertFalse(result["leak"])

    def test_dns_leak_unknown_when_evidence_missing(self):
        result = rq.evaluate_dns_leak([], ["203.0.113.53"])
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["leak"])

    def test_check_dns_path_combines_local_doh_and_leak_evidence(self):
        def fake_query(name, qtype, port, timeout=3, server="127.0.0.1"):
            if name == rq.RESOLVER_ECHO_DOMAIN:
                return {"status": "ok", "answers": ["198.51.100.53"]}
            return {"status": "ok" if qtype == 1 else "no_answer",
                    "answers": ["198.51.100.1"] if qtype == 1 else []}

        def fake_curl(proxy, url, timeout, body=False):
            return {"status": 200, "returncode": 0, "via_proxy": True,
                    "body": json.dumps({"Status": 0, "Answer": [{"data": "198.51.100.1"}]})}

        with patch.object(rq, "query_dns_server", side_effect=fake_query), \
                patch.object(rq, "system_resolver_echo", return_value={"status": "ok", "answers": ["203.0.113.53"]}), \
                patch.object(rq, "curl", side_effect=fake_curl):
            result = rq.check_dns_path(19053, "http://127.0.0.1:19000", 3)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["ok"])
        self.assertEqual(result["leak"]["status"], "no_leak_observed")
        self.assertTrue(result["doh_via_proxy"]["ok"])

    def test_check_dns_path_flags_direct_resolver_leak(self):
        def fake_query(name, qtype, port, timeout=3, server="127.0.0.1"):
            if name == rq.RESOLVER_ECHO_DOMAIN:
                return {"status": "ok", "answers": ["203.0.113.53"]}
            return {"status": "ok" if qtype == 1 else "no_answer", "answers": []}

        with patch.object(rq, "query_dns_server", side_effect=fake_query), \
                patch.object(rq, "system_resolver_echo", return_value={"status": "ok", "answers": ["203.0.113.53"]}), \
                patch.object(rq, "curl", return_value={"status": 200, "returncode": 0,
                                                       "body": json.dumps({"Answer": [{"data": "x"}]})}):
            result = rq.check_dns_path(19053, "http://127.0.0.1:19000", 3)
        self.assertEqual(result["status"], "leak_suspected")
        self.assertFalse(result["ok"])

    def test_dns_query_parser_handles_a_and_nxdomain(self):
        query_id, query = rq._build_dns_query("example.test", 1, 7)
        name = b"\x07example\x04test\x00"
        header = __import__("struct").pack("!HHHHHH", query_id, 0x8180, 1, 1, 0, 0)
        question = name + __import__("struct").pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + __import__("struct").pack("!HHIH", 1, 1, 60, 4) + bytes([198, 51, 100, 9])
        rcode, answers, status = rq._parse_dns_response(header + question + answer, 1)
        self.assertEqual((rcode, status, answers), (0, "ok", ["198.51.100.9"]))
        nx_header = __import__("struct").pack("!HHHHHH", query_id, 0x8183, 1, 0, 0, 0)
        rcode, answers, status = rq._parse_dns_response(nx_header + question, 1)
        self.assertEqual((rcode, status, answers), (3, "nxdomain", []))


class AppProbeTests(unittest.TestCase):
    def test_multi_target_http_status_requires_repeated_or_consistent_evidence(self):
        repeated_403 = rq.classify_multi_target_http([403, 403, 200])
        self.assertEqual(repeated_403["attribution"], "target_or_network_policy")
        mixed = rq.classify_multi_target_http([403, 500, 200])
        self.assertEqual(mixed["attribution"], "unknown")
        consistent_500 = rq.classify_multi_target_http([500, 500])
        self.assertEqual(consistent_500["attribution"], "target_or_upstream_service")

    def test_meaningful_401_and_302_are_preserved_as_reachable(self):
        auth = rq.classify_app_probe("chatgpt", {"status": 401, "returncode": 0}, {200, 301, 302, 401})
        self.assertTrue(auth["ok"])
        self.assertEqual(auth["outcome"], "reachable")
        self.assertEqual(auth["status"], 401)
        self.assertEqual(auth["http_class"], "auth_challenge_endpoint_reachable")
        redirect = rq.classify_app_probe("gemini", {"status": 302, "returncode": 0}, {200, 301, 302})
        self.assertTrue(redirect["ok"])
        self.assertEqual(redirect["http_class"], "redirect_response_preserved")

    def test_app_anomalies_are_distinguished(self):
        cases = [
            ({"status": 403, "returncode": 0}, "region_restricted"),
            ({"status": 451, "returncode": 0}, "region_restricted"),
            ({"status": 503, "returncode": 0}, "service_outage"),
            ({"status": 429, "returncode": 0}, "rate_limited"),
            ({"status": 0, "returncode": 28, "error": "timeout", "error_category": "timeout"}, "timeout"),
            ({"status": 0, "returncode": 7, "error": "Connection refused", "error_category": "connection_refused"}, "connection_refused"),
            ({"status": 0, "returncode": 35, "error": "TLS handshake failed", "error_category": "tls_handshake_failed"}, "tls_handshake_failed"),
        ]
        for probe, expected in cases:
            with self.subTest(expected=expected):
                result = rq.classify_app_probe("chatgpt", probe, {200, 301, 302, 401})
                self.assertFalse(result["ok"])
                self.assertEqual(result["outcome"], expected)

    def test_transport_and_proxy_auth_failures_are_classified(self):
        self.assertEqual(rq.classify_curl_failure(28, "Operation timed out"), "timeout")
        self.assertEqual(rq.classify_curl_failure(7, "Failed to connect"), "connection_refused")
        self.assertEqual(rq.classify_curl_failure(35, "TLS handshake failed"), "tls_handshake_failed")
        self.assertEqual(rq.classify_curl_failure(97, "Proxy CONNECT aborted"), "proxy_path_error")
        auth = rq.classify_app_probe("gemini", {"status": 407, "returncode": 0}, {200, 301, 302})
        self.assertEqual(auth["outcome"], "proxy_auth_error")

    def test_loopback_upstream_makes_sentinel_inconclusive_not_bypass(self):
        result = rq.check_proxy_rule_bypass("http://127.0.0.1:19000", 2, upstream_host="127.0.0.1")
        self.assertEqual(result["status"], "inconclusive_local_upstream")
        self.assertIsNone(result["bypass"])
        self.assertFalse(result["sentinel_hit"])

    def test_curl_never_follows_redirect_and_explicitly_disables_noproxy(self):
        completed = type("C", (), {"returncode": 0, "stdout": "\n__SMARTSUB__302|0.01|0.02|0.03|127.0.0.1|0",
                                   "stderr": ""})()
        with patch.object(rq.subprocess, "run", return_value=completed) as run:
            probe = rq.curl("http://127.0.0.1:18890", "https://example.test/", 3)
        args = run.call_args[0][0]
        self.assertIn("-x", args)
        self.assertIn("--noproxy", args)
        self.assertNotIn("-L", args)
        self.assertEqual(probe["status"], 302)
        self.assertTrue(probe["via_proxy"])


class ScoringCategoryTests(unittest.TestCase):
    def test_fully_verified_is_explainable_and_scores_all_dimensions(self):
        result = rq.finalize_result(full_result())
        self.assertEqual(result["category"], "fully_verified")
        self.assertTrue(result["passed"])
        self.assertTrue(result["usable"])
        self.assertEqual(result["score"]["total"], 100)
        self.assertEqual(sum(d["score"] for d in result["score"]["dimensions"].values()), 100)
        for dimension in ("tunnel", "exit_identity", "region", "dns_path", "apps",
                          "latency_stability_failures"):
            self.assertIn(dimension, result["score"]["dimensions"])
            self.assertTrue(result["score"]["dimensions"][dimension]["reasons"])

    def test_one_service_failure_does_not_reject_the_node(self):
        row = full_result()
        row["apps"]["gemini"] = {"ok": False, "outcome": "region_restricted", "status": 403}
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "proxy_usable_with_restricted_services")
        self.assertTrue(result["usable"])
        self.assertFalse(result["passed"])
        self.assertEqual(result["failure"]["stage"], "unknown")
        self.assertLess(result["score"]["total"], 100)

    def test_unknown_region_and_unknown_exit_type_remain_usable_unknown(self):
        row = full_result()
        row["declared_country"] = "unknown"
        row["region"] = rq.evaluate_region("unknown", "US")
        row["exit_identity"]["exit_type"] = "unknown"
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "proxy_usable_with_unknown_info")
        self.assertTrue(result["usable"])
        self.assertIn("region_unknown", result["category_reason"])

    def test_rotating_exit_invalidates_app_evidence_into_unknown_not_failure(self):
        row = full_result()
        row["exit_identity"]["stability"] = {"status": "rotating", "stable": False}
        for app in row["apps"].values():
            app["ok"] = False
            app["outcome"] = "unknown_exit_rotated"
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "proxy_usable_with_unknown_info")
        self.assertIn("exit_identity_rotated", result["category_reason"])

    def test_tunnel_failure_is_verification_failed(self):
        row = full_result()
        row["tunnel"]["established"] = False
        row["failure"] = {"stage": "tunnel", "reason": "mihomo_tunnel_egress_failed"}
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "verification_failed")
        self.assertFalse(result["usable"])
        self.assertEqual(result["score"]["dimensions"]["tunnel"]["score"], 0)

    def test_direct_bypass_detected_is_verification_failed(self):
        row = full_result()
        row["proxy_path"]["direct_bypass"] = {"status": "direct_bypass_detected", "bypass": True}
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "verification_failed")

    def test_budget_exhausted_before_start_is_insufficient_sample(self):
        row = full_result()
        row["tunnel"]["established"] = False
        row["budget_exhausted"] = True
        row["failure"] = {"stage": "budget", "reason": "total_budget_exhausted_before_start"}
        result = rq.finalize_result(row)
        self.assertEqual(result["category"], "insufficient_sample")
        self.assertFalse(result["usable"])


class ProbeLifecycleTests(unittest.TestCase):
    def candidate(self, name="US vless node"):
        return {
            "id": "a" * 64, "node_id": "a" * 64, "endpoint_id": "b" * 64,
            "uri": "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443#US",
            "proxy": {"name": name, "type": "vless", "server": "203.0.113.1", "port": 443,
                      "uuid": "11111111-2222-4333-8444-555555555555"},
            "name": name, "protocol": "vless", "country": "US",
        }

    class FakeProcess:
        def __init__(self, exit_code=None):
            self.exit_code = exit_code
            self.terminated = False
            self.killed = False

        def poll(self):
            return self.exit_code

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            if self.exit_code is None:
                self.exit_code = 0
            return self.exit_code

    def test_full_probe_binds_evidence_distinguishes_entry_and_exit(self):
        fake_proc = self.FakeProcess()
        exit_info = {"lookup": "ok", "via_proxy": True, "exit_ip": "198.51.100.20",
                     "country_code": "US", "country_name": "United States", "asn": "AS64500",
                     "provider": "test", "attempts": [], "summary": {"type": "hosting"}}

        def fake_curl(proxy, url, timeout, body=False):
            return {"status": 204 if "generate_204" in url else 302, "returncode": 0,
                    "total_ms": 800, "connect_ms": 100, "tls_ms": 200, "via_proxy": True}

        with tempfile.TemporaryDirectory() as td:
            mihomo = Path(td) / "mihomo"
            mihomo.write_bytes(b"fake")
            with patch.object(rq.subprocess, "Popen", return_value=fake_proc), \
                    patch.object(rq, "curl", side_effect=fake_curl), \
                    patch.object(rq, "lookup_exit_identity_via_proxy", return_value=exit_info), \
                    patch.object(rq, "probe_exit_family", side_effect=[
                        {"family": "ipv4", "status": "ok", "exit_ip": "198.51.100.20"},
                        {"family": "ipv6", "status": "unavailable", "exit_ip": "unknown"}]), \
                    patch.object(rq, "check_proxy_rule_bypass",
                                 return_value={"status": "proxy_rule_enforced", "bypass": False}), \
                    patch.object(rq, "check_dns_path", return_value={
                        "status": "ok", "ok": True, "path_ok": True,
                        "doh_via_proxy": {"ok": True, "answer_count": 1},
                        "ipv6_dns": {"status": "ok", "A_available": True, "AAAA_available": True},
                        "leak": {"status": "no_leak_observed", "leak": False}}):
                result = rq.probe_candidate(self.candidate(), mihomo, 19001, 19002, 3)
        self.assertTrue(result["tunnel"]["established"])
        self.assertEqual(result["entry_identity"]["entry_ip"], "203.0.113.1")
        self.assertEqual(result["exit_identity"]["exit_ip"], "198.51.100.20")
        self.assertNotEqual(result["entry_identity"]["entry_ip"], result["exit_identity"]["exit_ip"])
        self.assertFalse(result["entry_identity"]["is_exit_ip"])
        self.assertEqual(result["exit_identity"]["exit_type"], "datacenter")
        self.assertEqual(result["category"], "fully_verified")
        bindings = [e for e in result["evidence"] if e["evidence_type"] == "application"]
        self.assertTrue(bindings)
        self.assertTrue(all(e["binding"] == {"exit_ip": "198.51.100.20"} for e in bindings))
        self.assertTrue(fake_proc.terminated)

    def test_process_exit_failure_redacts_secrets_and_terminates(self):
        fake_proc = self.FakeProcess(exit_code=1)

        def popen(command, **kwargs):
            log_path = Path(command[command.index("-d") + 1]) / "mihomo.log"
            # write to the same stream opened by probe_candidate via stdout kwarg
            stream = kwargs.get("stdout")
            stream.write(b"password: super-secret-value\nvless://11111111-2222-4333-8444-555555555555@bad.test:443\n")
            stream.flush()
            return fake_proc

        with tempfile.TemporaryDirectory() as td:
            mihomo = Path(td) / "mihomo"
            mihomo.write_bytes(b"fake")
            with patch.object(rq.subprocess, "Popen", side_effect=popen):
                result = rq.probe_candidate(self.candidate(), mihomo, 19011, 19012, 2)
        serialized = json.dumps(result, default=str)
        self.assertEqual(result["category"], "verification_failed")
        self.assertEqual(result["failure"]["stage"], "process_runtime")
        self.assertNotIn("super-secret-value", serialized)
        self.assertNotIn("11111111-2222-4333-8444-555555555555", serialized)
        self.assertNotIn("bad.test", serialized)

    def test_process_start_error_marks_all_unverified_fields_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            mihomo = Path(td) / "mihomo"
            mihomo.write_bytes(b"fake")
            with patch.object(rq.subprocess, "Popen", side_effect=OSError("cannot exec")):
                result = rq.probe_candidate(self.candidate(), mihomo, 19031, 19032, 2)
        self.assertEqual(result["failure"]["stage"], "process_start")
        self.assertEqual(result["failure"]["reason"], "mihomo_process_start_error")
        self.assertEqual(result["category"], "verification_failed")
        self.assertEqual(result["exit_identity"]["exit_ip"], "unknown")
        self.assertEqual(result["region"]["actual_country"], "unknown")
        self.assertEqual(result["dns"]["status"], "unknown")
        self.assertEqual(result["ip_intel"]["ipv4"]["status"], "unknown")
        self.assertTrue(all(app["outcome"] == "unknown" for app in result["apps"].values()))

    def test_timeout_budget_cleans_up_process_and_returns_insufficient_sample(self):
        fake_proc = self.FakeProcess()
        with tempfile.TemporaryDirectory() as td:
            mihomo = Path(td) / "mihomo"
            mihomo.write_bytes(b"fake")
            with patch.object(rq.subprocess, "Popen", return_value=fake_proc), \
                    patch.object(rq, "curl", return_value={
                        "status": 0, "returncode": 28, "error": "timeout",
                        "error_category": "timeout"}):
                result = rq.probe_candidate(self.candidate(), mihomo, 19021, 19022, 1,
                                            deadline=time.monotonic() + 0.2)
        self.assertTrue(result["budget_exhausted"])
        self.assertEqual(result["category"], "insufficient_sample")
        self.assertTrue(fake_proc.terminated)
        self.assertIn("process_cleanup", result["tunnel"])

    def test_stop_process_kills_when_terminate_does_not_exit(self):
        class Stubborn:
            polled = 0

            def poll(self):
                return None

            def terminate(self):
                pass

            def wait(self, timeout=None):
                if timeout is not None and self.polled == 0:
                    self.polled += 1
                    raise __import__("subprocess").TimeoutExpired("x", timeout)
                return -9

            def kill(self):
                self.killed = True

        proc = Stubborn()
        state = rq._stop_process(proc, grace=0.01)
        self.assertTrue(state["terminated"])
        self.assertTrue(state["killed"])


class ConcurrencyAndBudgetTests(unittest.TestCase):
    def test_workers_run_concurrently_without_exceeding_limit(self):
        active = 0
        max_active = 0
        lock = threading.Lock()
        candidates = [{"id": f"node-{i}", "name": f"n{i}", "protocol": "vless", "country": "US"}
                      for i in range(6)]

        def worker(candidate, port, dns_port, deadline):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            row = full_result()
            row["id"] = candidate["id"]
            return row

        rows, elapsed = rq.run_verification(candidates, worker, concurrency=2, total_budget=10, timeout=2)
        self.assertEqual(len(rows), 6)
        self.assertLessEqual(max_active, 2)
        self.assertEqual(max_active, 2)
        self.assertLess(elapsed, 2.0)

    def test_total_budget_stops_queued_work_as_insufficient_sample(self):
        candidates = [{"id": f"node-{i}", "name": f"n{i}", "protocol": "vless", "country": "US"}
                      for i in range(4)]
        started = []

        def worker(candidate, port, dns_port, deadline):
            started.append(candidate["id"])
            time.sleep(0.08)
            row = full_result()
            row["id"] = candidate["id"]
            return row

        rows, _ = rq.run_verification(candidates, worker, concurrency=1, total_budget=0.05, timeout=1,
                                      node_budget=5)
        self.assertEqual(len(rows), 4)
        self.assertEqual(len(started), 1)
        self.assertEqual(rows[0]["category"], "fully_verified")
        self.assertTrue(all(r["category"] == "insufficient_sample" for r in rows[1:]))
        self.assertTrue(all(r["attempted"] is False for r in rows[1:]))

    def test_port_allocator_returns_unique_ports(self):
        allocator = rq.PortAllocator(21000)
        ports = [allocator.allocate() for _ in range(8)]
        self.assertEqual(len(set(ports)), 8)
        self.assertTrue(all(1024 < port < 65535 for port in ports))


class ReportAndRedactionTests(unittest.TestCase):
    def test_main_writes_usable_pool_report_and_separates_stages(self):
        candidates = [
            {"id": "node-a", "node_id": "node-a", "endpoint_id": "ep-a", "uri": "vless://ok@example.test:443#US",
             "proxy": {"name": "US ok", "type": "vless", "server": "example.test", "port": 443, "uuid": "ok"},
             "name": "US ok", "protocol": "vless", "country": "US"},
            {"id": "node-b", "node_id": "node-b", "endpoint_id": "ep-b", "uri": "vless://no@example.test:443#US",
             "proxy": {"name": "US no", "type": "vless", "server": "example.test", "port": 443, "uuid": "no"},
             "name": "US no", "protocol": "vless", "country": "US"},
        ]
        good = full_result()
        good["id"] = "node-a"
        failed = full_result()
        failed["id"] = "node-b"
        failed["tunnel"]["established"] = False
        failed["failure"] = {"stage": "tunnel", "reason": "mihomo_tunnel_egress_failed"}
        rows = [rq.finalize_result(good), rq.finalize_result(failed)]

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            mihomo = td / "mihomo"
            mihomo.write_bytes(b"fake")
            out_yaml = td / "out" / "providers.yaml"
            out_txt = td / "out" / "providers.txt"
            report_path = td / "out" / "report.json"
            with patch.object(rq, "read_candidates", return_value=(candidates, [])), \
                    patch.object(rq, "prescreen_tcp_candidates", return_value=(candidates, {
                        "input": 2, "alive": 2, "skipped_udp": 0, "dead_dropped": 0,
                    })) as prescreen, \
                    patch.object(rq, "run_verification", return_value=(rows, 1.5)):
                rc = rq.main(["--input", str(mihomo), "--mihomo", str(mihomo),
                              "--output-yaml", str(out_yaml), "--output-uris", str(out_txt),
                              "--report", str(report_path), "--max-candidates", "2"])
                prescreen.assert_called_once()
            self.assertEqual(rc, 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            output_uris = out_txt.read_text(encoding="utf-8")
        self.assertEqual(report["summary"]["candidates_tested"], 2)
        self.assertEqual(report["summary"]["tunnel_established"], 1)
        self.assertEqual(report["summary"]["exit_ip_success"], 2)
        self.assertEqual(report["summary"]["fully_verified"], 1)
        self.assertEqual(report["summary"]["usable"], 1)
        self.assertEqual(report["summary"]["failure_reasons_by_stage"], {"tunnel": 1})
        self.assertIn("vless://ok@", output_uris)
        self.assertNotIn("vless://no@", output_uris)
        self.assertEqual(report["summary"]["category_counts"]["verification_failed"], 1)

    def test_main_writes_empty_report_and_returns_nonzero_when_tcp_prescreen_drops_all(self):
        candidates = [
            {"id": "node-a", "node_id": "node-a", "endpoint_id": "ep-a",
             "uri": "vless://ok@example.test:443#US",
             "proxy": {"name": "US ok", "type": "vless", "server": "example.test",
                       "port": 443, "uuid": "ok"},
             "name": "US ok", "protocol": "vless", "country": "US"},
        ]

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            mihomo = td / "mihomo"
            mihomo.write_bytes(b"fake")
            report_path = td / "out" / "report.json"
            out_yaml = td / "out" / "providers.yaml"
            out_txt = td / "out" / "providers.txt"
            with patch.object(rq, "read_candidates", return_value=(candidates, [])), \
                    patch.object(rq, "prescreen_tcp_candidates", return_value=([], {
                        "input": 1, "alive": 0, "skipped_udp": 0, "dead_dropped": 1,
                    })) as prescreen:
                rc = rq.main(["--input", str(mihomo), "--mihomo", str(mihomo),
                              "--output-yaml", str(out_yaml), "--output-uris", str(out_txt),
                              "--report", str(report_path), "--max-candidates", "1"])
                prescreen.assert_called_once()

            self.assertEqual(rc, 2)
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["exit_code"], 2)
            self.assertEqual(report["results"], [])
            self.assertEqual(report["summary"]["candidates_available"], 1)
            self.assertEqual(report["summary"]["candidates_selected"], 0)
            self.assertEqual(report["summary"]["candidates_tested"], 0)
            self.assertEqual(report["summary"]["tcp_prescreen"],
                             {"input": 1, "alive": 0, "skipped_udp": 0, "dead_dropped": 1})
            self.assertTrue(out_yaml.is_file())
            self.assertEqual(out_txt.read_text(encoding="utf-8"), "")

    def test_report_policy_never_contains_proxy_uris(self):
        payload = rq.finalize_result(full_result())
        serialized = json.dumps(payload, default=str)
        self.assertNotIn("vless://", serialized)
        self.assertNotIn("password", serialized.lower())


if __name__ == "__main__":
    unittest.main()
