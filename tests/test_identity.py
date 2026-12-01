import unittest

from scripts.identity import current_run_id, endpoint_id, evidence_binding, node_id, source_id


class IdentityContractTests(unittest.TestCase):
    def test_node_id_preserves_legacy_algorithm_and_ignores_name(self):
        a = {"type": "vless", "server": "EXAMPLE.com", "port": 443, "uuid": "secret", "name": "A"}
        b = dict(a, name="B")
        self.assertEqual(node_id(a), node_id(b))

    def test_endpoint_id_ignores_credentials_but_tracks_transport(self):
        a = {"type": "vless", "server": "EXAMPLE.com", "port": 443, "uuid": "one", "network": "ws",
             "ws-opts": {"path": "/x"}}
        b = dict(a, uuid="two")
        c = dict(a, network="tcp")
        self.assertEqual(endpoint_id(a), endpoint_id(b))
        self.assertNotEqual(endpoint_id(a), endpoint_id(c))

    def test_endpoint_normalizes_host_case(self):
        a = {"type": "vless", "server": "EXAMPLE.com", "port": 443, "uuid": "x"}
        b = {"type": "vless", "server": "example.COM", "port": 443, "uuid": "y"}
        self.assertEqual(endpoint_id(a), endpoint_id(b))

    def test_source_id_is_stable_and_kind_scoped(self):
        self.assertEqual(source_id("page", "https://EXAMPLE.com/path#frag"),
                         source_id("page", "https://example.com/path"))
        self.assertNotEqual(source_id("page", "https://example.com/path"),
                            source_id("subscription", "https://example.com/path"))

    def test_run_id_is_present(self):
        self.assertTrue(current_run_id())

    def test_evidence_binding_uses_the_correct_identity_scope(self):
        node = "a" * 64
        endpoint = "b" * 64
        self.assertEqual(evidence_binding("configuration", node_id_value=node), {"node_id": node})
        self.assertEqual(evidence_binding("connectivity", endpoint_id_value=endpoint), {"endpoint_id": endpoint})
        self.assertEqual(evidence_binding("application", exit_ip="203.0.113.9"), {"exit_ip": "203.0.113.9"})
        with self.assertRaises(ValueError):
            evidence_binding("application", node_id_value=node, endpoint_id_value=endpoint)


if __name__ == "__main__":
    unittest.main()
