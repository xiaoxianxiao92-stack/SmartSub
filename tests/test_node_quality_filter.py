import unittest
from unittest.mock import patch

import requests

from node_quality_filter import NodeQualityFilter


class IpApiCircuitBreakerTests(unittest.TestCase):
    def test_stops_looking_up_after_three_consecutive_provider_failures(self):
        tool = NodeQualityFilter.__new__(NodeQualityFilter)
        tool.ip_risk_config = {
            "enabled": True,
            "provider": "ipapi",
            "check_top_nodes": 6,
        }
        tool.region_config = {}
        tool._sort_key = lambda node: node.get("score", 0)
        nodes = [
            {"host": f"203.0.113.{index}", "score": 100 - index}
            for index in range(1, 7)
        ]

        with patch(
            "node_quality_filter.requests.get",
            side_effect=requests.Timeout("simulated ip-api timeout"),
        ) as get, patch("node_quality_filter.time.sleep") as sleep:
            result = tool.check_ip_risk(nodes)

        self.assertEqual(get.call_count, 3)
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual({node["host"] for node in result}, {node["host"] for node in nodes})
        self.assertTrue(all("country" not in node for node in result))


if __name__ == "__main__":
    unittest.main()
