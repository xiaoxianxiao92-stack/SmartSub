import datetime as dt
import unittest
from scripts.cloud_robot import region_rank, update_state, stable_node_id

class CloudRobotTests(unittest.TestCase):
 def test_region_order(self):
  self.assertLess(region_rank("US"),region_rank("DE"));self.assertLess(region_rank("DE"),region_rank("JP"));self.assertLess(region_rank("JP"),region_rank("UNK"))
 def test_identity_ignores_display_name(self):
  a={"type":"vless","server":"example.com","port":443,"uuid":"secret","name":"A"};b=dict(a,name="B")
  self.assertEqual(stable_node_id(a),stable_node_id(b))
 def test_three_consecutive_days(self):
  state={"required_consecutive_days":3,"nodes":{}};candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  passed={"chatgpt":{"ok":True},"gemini":{"ok":True},"roblox":{"ok":True}};day=dt.date(2026,1,1)
  self.assertEqual(update_state(state,candidate,passed,day),("provisional",1))
  self.assertEqual(update_state(state,candidate,passed,day+dt.timedelta(days=1)),("provisional",2))
  self.assertEqual(update_state(state,candidate,passed,day+dt.timedelta(days=2)),("formal",3))
 def test_failure_resets_streak(self):
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2}}}
  candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  failed={"chatgpt":{"ok":True},"gemini":{"ok":False},"roblox":{"ok":True}}
  self.assertEqual(update_state(state,candidate,failed,dt.date(2026,1,2)),("rejected",0))
 def test_gap_resets_streak(self):
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2}}}
  candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  passed={"chatgpt":{"ok":True},"gemini":{"ok":True},"roblox":{"ok":True}}
  self.assertEqual(update_state(state,candidate,passed,dt.date(2026,1,3)),("provisional",1))
class ExitIdentityTests(unittest.TestCase):
 def setUp(self):
  from scripts.cloud_robot import compare_exit_observations
  self.compare=compare_exit_observations
  self.first={"exit_ip":"203.0.113.10","exit_country":"US","exit_country_name":"United States","exit_asn":"AS64500"}
 def test_two_matching_observations_are_stable(self):
  result=self.compare(self.first,dict(self.first))
  self.assertEqual(result["status"],"stable")
  self.assertTrue(result["stable"])
 def test_ip_change_within_run_is_rotating(self):
  second=dict(self.first,exit_ip="203.0.113.11")
  self.assertEqual(self.compare(self.first,second)["status"],"rotating")
 def test_country_change_within_run_is_rotating(self):
  second=dict(self.first,exit_country="DE")
  self.assertEqual(self.compare(self.first,second)["status"],"rotating")
 def test_asn_change_within_run_is_rotating(self):
  second=dict(self.first,exit_asn="AS64501")
  self.assertEqual(self.compare(self.first,second)["status"],"rotating")
 def test_missing_identity_is_unknown(self):
  second=dict(self.first,exit_asn=None)
  self.assertEqual(self.compare(self.first,second)["status"],"unknown")
 def test_cross_round_ip_change_clears_streak_and_evidence(self):
  from scripts.cloud_robot import update_state
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2,"exit_ip":"203.0.113.10","exit_country":"US","app_results":{"chatgpt":{"ok":True}}}}}
  candidate={"id":"abc","node_id":"abc","country":"US","protocol":"vless","name":"US Vless","endpoint_id":"ep"}
  stability={"status":"stable","stable":True,"exit_ip":"203.0.113.11","exit_country":"US","exit_country_name":"United States","exit_asn":"AS64500"}
  apps={"chatgpt":{"ok":True},"gemini":{"ok":True}}
  self.assertEqual(update_state(state,candidate,{"exit_stability":stability,"apps":apps},dt.date(2026,1,2)),("identity_changed",0))
  self.assertEqual(state["nodes"]["abc"]["app_results"],{})
 def test_cross_round_country_change_clears_streak_and_evidence(self):
  from scripts.cloud_robot import update_state
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2,"exit_ip":"203.0.113.10","exit_country":"US","app_results":{"chatgpt":{"ok":True}}}}}
  candidate={"id":"abc","node_id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  stability={"status":"stable","stable":True,"exit_ip":"203.0.113.10","exit_country":"DE","exit_country_name":"Germany","exit_asn":"AS64500"}
  self.assertEqual(update_state(state,candidate,{"exit_stability":stability,"apps":{"chatgpt":{"ok":True}}},dt.date(2026,1,2)),("identity_changed",0))
  self.assertEqual(state["nodes"]["abc"]["app_results"],{})
 def test_rotating_node_never_accumulates_streak(self):
  from scripts.cloud_robot import update_state
  state={"required_consecutive_days":3,"nodes":{}}
  candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  stability={"status":"rotating","stable":False,"exit_ip":"203.0.113.11","exit_country":"US","exit_asn":"AS64500"}
  self.assertEqual(update_state(state,candidate,{"exit_stability":stability,"apps":{"chatgpt":{"ok":True}}},dt.date(2026,1,2)),("rotating",0))
 def test_legacy_state_does_not_reuse_old_app_evidence(self):
  from scripts.cloud_robot import update_state
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2,"app_results":{"chatgpt":{"ok":True}}}}}
  candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  stability={"status":"stable","stable":True,"exit_ip":"203.0.113.10","exit_country":"US","exit_country_name":"United States","exit_asn":"AS64500"}
  self.assertEqual(update_state(state,candidate,{"exit_stability":stability,"apps":{"chatgpt":{"ok":True}}},dt.date(2026,1,2)),("provisional",1))
 def test_region_distribution_uses_measured_country_only(self):
  from scripts.cloud_robot import region_distribution
  result=region_distribution([{"exit_country":"US"},{"exit_country":"DE"},{"exit_country":"JP"},{"exit_country":None}])
  self.assertEqual(result["US"]["count"],1)
  self.assertEqual(result["Europe"]["count"],1)
  self.assertEqual(result["Asia"]["count"],1)
  self.assertEqual(result["Other"]["count"],0)

 def test_parse_flat_iplogs_summary(self):
  from scripts.cloud_robot import parse_exit_identity
  result=parse_exit_identity({"ip":"203.0.113.10","country_code":"US","country":"United States","asn":"AS64500"})
  self.assertEqual(result["exit_ip"],"203.0.113.10")
  self.assertEqual(result["exit_country"],"US")
  self.assertEqual(result["exit_asn"],"AS64500")
 def test_parse_nested_ip_info(self):
  from scripts.cloud_robot import parse_exit_identity
  result=parse_exit_identity({"ip_info":{"ip":"203.0.113.10","country_code":"DE","country":"Germany","asn":"AS64501"}})
  self.assertEqual(result["exit_country"],"DE")
  self.assertEqual(result["exit_asn"],"AS64501")

 def test_region_policy_uses_formal_majority_when_available(self):
  from scripts.cloud_robot import choose_region_policy
  formal=[{"exit_country":"US"},{"exit_country":"US"},{"exit_country":"DE"}]
  allowed,explicit,bootstrap=choose_region_policy("",formal)
  self.assertEqual(allowed,{"US"})
  self.assertFalse(explicit)
  self.assertFalse(bootstrap)
 def test_region_policy_waits_for_confirmation_without_baseline(self):
  from scripts.cloud_robot import choose_region_policy
  allowed,explicit,bootstrap=choose_region_policy("",[])
  self.assertEqual(allowed,set())
  self.assertFalse(explicit)
  self.assertTrue(bootstrap)
 def test_explicit_regions_override_majority(self):
  from scripts.cloud_robot import choose_region_policy
  formal=[{"exit_country":"US"},{"exit_country":"US"},{"exit_country":"DE"}]
  allowed,explicit,bootstrap=choose_region_policy("Europe,Asia",formal)
  self.assertEqual(allowed,{"Europe","Asia"})
  self.assertTrue(explicit)
  self.assertFalse(bootstrap)


 def test_asn_only_change_between_runs_does_not_reset_streak(self):
  from scripts.cloud_robot import update_state
  state={"required_consecutive_days":3,"nodes":{"abc":{"last_test_date":"2026-01-01","pass_streak":2,"exit_ip":"203.0.113.10","exit_country":"US","exit_asn":"AS64500"}}}
  candidate={"id":"abc","country":"US","protocol":"vless","name":"US Vless"}
  stability={"status":"stable","stable":True,"exit_ip":"203.0.113.10","exit_country":"US","exit_country_name":"United States","exit_asn":"AS64501"}
  self.assertEqual(update_state(state,candidate,{"exit_stability":stability,"apps":{"chatgpt":{"ok":True}}},dt.date(2026,1,2)),("formal",3))


class MihomoDiagnosticTests(unittest.TestCase):
 def test_five_failure_categories(self):
  from scripts.cloud_robot import classify_mihomo_failure
  cases=[
   ((False,None,False), "mihomo_process_start_error"),
   ((True,1,False), "mihomo_process_exited"),
   ((True,None,False), "mihomo_proxy_port_not_ready"),
   ((True,None,True,None,0,True), "mihomo_probe_timeout"),
   ((True,None,True,7,0,False,"Failed to connect"), "mihomo_probe_http_error"),
  ]
  for args,expected in cases:
   with self.subTest(expected=expected):
    self.assertEqual(classify_mihomo_failure(*args)["category"],expected)
 def test_connection_failure_is_a_subreason(self):
  from scripts.cloud_robot import classify_mihomo_failure
  result=classify_mihomo_failure(True,None,True,7,0,False,"Failed to connect")
  self.assertEqual(result["subreason"],"node_connection_failed")
 def test_classify_mihomo_log_extracts_upstream_handshake_errors(self):
  from scripts.cloud_robot import classify_mihomo_log
  self.assertEqual(classify_mihomo_log("failed to dial WebSocket: unexpected status: 409")["upstream_error"],"websocket_handshake_http_409")
  self.assertEqual(classify_mihomo_log("connect error: unexpected status: 403 Forbidden")["upstream_error"],"upstream_connect_http_403")
  self.assertEqual(classify_mihomo_log("remote error: tls: handshake failure")["upstream_error"],"upstream_tls_handshake_failure")
  self.assertEqual(classify_mihomo_log("no upstream warning"),{})

 def test_classify_curl_tls_unexpected_eof(self):
  from scripts.cloud_robot import classify_curl_error
  self.assertEqual(classify_curl_error("curl: (35) TLS connect error: unexpected eof while reading")["upstream_error"],"upstream_tls_unexpected_eof")
  self.assertEqual(classify_curl_error("curl: (28) Connection timed out"),{})

 def test_parse_curl_metrics_preserves_connection_phase_timings(self):
  from scripts.cloud_robot import parse_curl_metrics
  result=parse_curl_metrics("204|203.0.113.7|0.001|0.020|0.140|0.310|0.315")
  self.assertEqual(result["http_status"],204)
  self.assertEqual(result["remote_ip"],"[IP_REDACTED]")
  self.assertEqual(result["time_connect_s"],0.02)
  self.assertEqual(result["time_appconnect_s"],0.14)
  self.assertEqual(result["time_total_s"],0.315)
 def test_parse_curl_metrics_handles_empty_or_malformed_output(self):
  from scripts.cloud_robot import parse_curl_metrics
  self.assertEqual(parse_curl_metrics(""),{})
  self.assertEqual(parse_curl_metrics("not|enough|fields"),{})

 def test_log_redaction_removes_proxy_secrets_and_addresses(self):
  from scripts.cloud_robot import redact_mihomo_log
  raw="uuid: 123e4567-e89b-12d3-a456-426614174000 server=203.0.113.8 url=vless://secret@example.com:443"
  clean=redact_mihomo_log(raw)
  self.assertNotIn("123e4567",clean)
  self.assertNotIn("203.0.113.8",clean)
  self.assertNotIn("vless://secret",clean)



class PublicChainProbeTests(unittest.TestCase):
 def test_classifies_dns_failure(self):
  from scripts.public_chain_probe import classify_failure
  self.assertEqual(classify_failure("curl: (6) Could not resolve host"),"dns")
 def test_classifies_tls_failure(self):
  from scripts.public_chain_probe import classify_failure
  self.assertEqual(classify_failure("SSL certificate problem"),"tls")
 def test_classifies_tcp_failure(self):
  from scripts.public_chain_probe import classify_failure
  self.assertEqual(classify_failure("Failed to connect to 127.0.0.1"),"tcp")
 def test_classifies_http_failure(self):
  from scripts.public_chain_probe import classify_failure
  self.assertEqual(classify_failure("",503),"http")

if __name__=="__main__":unittest.main()


class CarryoverTests(unittest.TestCase):
 def test_historical_seed_is_merged_and_deduplicated_by_node_id(self):
  from scripts.cloud_robot import merge_carryover_candidates
  seed={"id":"seed","node_id":"seed","uri":"vless://seed","name":"seed"}
  fresh={"id":"fresh","node_id":"fresh","uri":"vless://fresh","name":"fresh"}
  duplicate={"id":"seed","node_id":"seed","uri":"vless://seed-old","name":"seed-old"}
  state={"nodes":{"seed":{"status":"bootstrap_observed"}}}
  merged,count,missing=merge_carryover_candidates([fresh],[duplicate],state)
  self.assertEqual([item["node_id"] for item in merged],["seed","fresh"])
  self.assertEqual(count,1)
  self.assertEqual(missing,[])

 def test_active_streak_node_is_merged_without_seed_flag(self):
  from scripts.cloud_robot import merge_carryover_candidates
  streak={"id":"streak","node_id":"streak","uri":"vless://streak","name":"streak"}
  fresh={"id":"fresh","node_id":"fresh","uri":"vless://fresh","name":"fresh"}
  state={"nodes":{"streak":{"status":"provisional","pass_streak":1,"uri":"vless://streak"}}}
  merged,count,missing=merge_carryover_candidates([fresh],[streak],state)
  self.assertEqual([item["node_id"] for item in merged],["streak","fresh"])
  self.assertEqual(count,1)
  self.assertEqual(missing,[])

 def test_historical_seed_uri_is_recovered_from_git_history(self):
  import subprocess
  from unittest.mock import patch
  from scripts.cloud_robot import read_historical_seed_candidates
  seed={"id":"seed","node_id":"seed","uri":"vless://seed","name":"seed"}
  state={"nodes":{"seed":{"status":"bootstrap_observed"}}}
  completed=[
   subprocess.CompletedProcess(["git","log"],0,"a"*40+"\n",""),
   subprocess.CompletedProcess(["git","show"],0,"vless://seed\n",""),
  ]
  with patch("scripts.cloud_robot.subprocess.run",side_effect=completed), \
       patch("scripts.cloud_robot.read_candidates",return_value=([seed],[])):
   recovered=read_historical_seed_candidates(state)
  self.assertEqual([item["node_id"] for item in recovered],["seed"])

 def test_missing_historical_seed_is_reported(self):
  from scripts.cloud_robot import merge_carryover_candidates
  state={"nodes":{"seed":{"status":"bootstrap_observed"}}}
  merged,count,missing=merge_carryover_candidates([],[],state)
  self.assertEqual(merged,[])
  self.assertEqual(count,0)
  self.assertEqual(missing,["seed"])
