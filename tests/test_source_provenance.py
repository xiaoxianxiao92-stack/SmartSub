import unittest

from scripts.source_provenance import make_source_record


class NodeSourceProvenanceTests(unittest.TestCase):
    def test_record_binds_node_to_one_way_source_fingerprint(self):
        node_uri = (
            "vless://11111111-2222-4333-8444-555555555555@example.net:443"
            "?encryption=none&security=tls&type=ws&host=cdn.example.net&path=%2Fedge"
        )
        source_url = "https://feeds.example/subscription?token=private-token-value"
        record = make_source_record(node_uri, source_url, "subscription")

        self.assertEqual(len(record["node_id"]), 64)
        self.assertEqual(len(record["source_id"]), 64)
        self.assertEqual(record["source_kind"], "subscription")
        self.assertEqual(record["source_domain"], "feeds.example")
        serialized = repr(record)
        self.assertNotIn("private-token-value", serialized)
        self.assertNotIn("11111111-2222-4333-8444-555555555555", serialized)
        self.assertNotIn("example.net", serialized)

    def test_same_node_and_source_produce_stable_ids(self):
        node_uri = "vless://11111111-2222-4333-8444-555555555555@example.net:443"
        source_url = "https://feeds.example/subscription?token=abc"
        first = make_source_record(node_uri, source_url, "subscription")
        second = make_source_record(node_uri, source_url, "subscription")
        self.assertEqual(first, second)

    def test_invalid_source_kind_is_rejected(self):
        with self.assertRaises(ValueError):
            make_source_record(
                "vless://11111111-2222-4333-8444-555555555555@example.net:443",
                "https://feeds.example/subscription",
                "unknown",
            )


if __name__ == "__main__":
    unittest.main()
