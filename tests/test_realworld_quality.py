import unittest

from scripts.realworld_quality import APP_PROBES, find_ip, summarize_ip, select_diverse


class RealWorldQualityTests(unittest.TestCase):
    def test_five_real_app_targets(self):
        names = [name for name, _, _ in APP_PROBES]
        self.assertEqual(names, ["chatgpt", "gemini", "roblox", "claude_ai", "anthropic"])

    def test_country_sampling_round_robins(self):
        candidates = [
            {"country":"US","protocol":"vless","name":"us1"},
            {"country":"US","protocol":"trojan","name":"us2"},
            {"country":"DE","protocol":"vless","name":"de1"},
            {"country":"JP","protocol":"ss","name":"jp1"},
        ]
        selected = select_diverse(candidates, 3)
        self.assertEqual([x["country"] for x in selected], ["US", "DE", "JP"])

    def test_find_ip_nested_summary(self):
        self.assertEqual(find_ip({"data": {"ip": "136.0.7.212"}}), "136.0.7.212")
        self.assertIsNone(find_ip({"ip": "not-an-ip"}))

    def test_ip_summary_is_compact(self):
        data = {"ip": "136.0.7.212", "country_code": "US", "asn": "AS123",
                "secret_token": "must-not-copy", "flags": {"proxy": True}}
        result = summarize_ip(data)
        self.assertEqual(result["ip"], "136.0.7.212")
        self.assertNotIn("secret_token", result)
        self.assertTrue(result["flags"]["proxy"])


if __name__ == "__main__":
    unittest.main()
