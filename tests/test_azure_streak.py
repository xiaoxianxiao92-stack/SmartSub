import datetime as dt
import unittest

from scripts.azure_streak import update_node


def passed_observation(ip="203.0.113.20", country="US", asn="AS64500"):
    return {
        "exit_ip": ip,
        "exit_country": country,
        "exit_asn": asn,
        "exit_country_name": "United States",
        "dns": {"status": "ok", "path_ok": True, "leak": "no_leak_observed"},
        "apps": {name: {"ok": True, "outcome": "reachable"} for name in ("chatgpt", "gemini", "roblox")},
    }


class AzureStreakTests(unittest.TestCase):
    def test_three_consecutive_days_reaches_formal(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        day = dt.date(2026, 12, 24)
        results = []
        for index in range(3):
            obs = [passed_observation(), passed_observation()]
            results.append(update_node(state, "node-a", obs, day + dt.timedelta(days=index))[0])
        self.assertEqual(results, ["provisional", "provisional", "formal"])
        self.assertEqual(state["nodes"]["node-a"]["pass_streak"], 3)

    def test_identity_change_resets_streak(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        day = dt.date(2026, 12, 24)
        update_node(state, "node-a", [passed_observation(), passed_observation()], day)
        update_node(state, "node-a", [passed_observation(ip="203.0.113.21", asn="AS64501"), passed_observation(ip="203.0.113.21", asn="AS64501")], day + dt.timedelta(days=1))
        self.assertEqual(state["nodes"]["node-a"]["status"], "identity_changed")
        self.assertEqual(state["nodes"]["node-a"]["pass_streak"], 0)

    def test_dns_leak_resets_to_rejected(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        leaked = passed_observation()
        leaked["dns"] = {"status": "leak_suspected", "path_ok": True, "leak": "leak_suspected"}
        status, streak = update_node(state, "node-a", [leaked, leaked], dt.date(2026, 12, 24))
        self.assertEqual(status, "dns_unknown_or_leak")
        self.assertEqual(streak, 0)

    def test_app_failure_resets_to_rejected(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        failed = passed_observation()
        failed["apps"]["roblox"] = {"ok": False, "outcome": "timeout"}
        status, streak = update_node(state, "node-a", [failed, failed], dt.date(2026, 12, 24))
        self.assertEqual(status, "application_connectivity_failed")
        self.assertEqual(streak, 0)

    def test_unknown_identity_resets_to_rejected(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        unknown = passed_observation(ip=None, country="unknown", asn="unknown")
        status, streak = update_node(state, "node-a", [unknown, unknown], dt.date(2026, 12, 24))
        self.assertEqual(status, "identity_changed_or_unknown")
        self.assertEqual(streak, 0)

    def test_two_observations_are_required(self):
        state = {"required_consecutive_days": 3, "nodes": {}}
        status, streak = update_node(state, "node-a", [passed_observation()], dt.date(2026, 12, 24))
        self.assertEqual(status, "insufficient_observations")
        self.assertEqual(streak, 0)


if __name__ == "__main__":
    unittest.main()
