import unittest

from scripts import generate_mihomo_config as config


class MihomoConfigTests(unittest.TestCase):
    def test_vless_xhttp_transport_is_preserved(self):
        url = "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&sni=example.com&type=xhttp&path=%2Fstream&host=cdn.example.com&encryption=none"
        proxy = config.build_proxy(url)
        self.assertEqual(proxy["type"], "vless")
        self.assertEqual(proxy["network"], "xhttp")
        self.assertEqual(proxy["xhttp-opts"]["path"], "/stream")
        self.assertEqual(proxy["xhttp-opts"]["headers"]["Host"], "cdn.example.com")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["servername"], "example.com")

    def test_vless_ws_short_form_aliases_are_preserved(self):
        url = "vless://11111111-2222-4333-8444-555555555555@example.com:8443?security=tls&serverName=edge.example.com&network=ws&path=%2Fws&host=edge.example.com&encryption=none"
        proxy = config.build_proxy(url)
        self.assertEqual(proxy["network"], "ws")
        self.assertEqual(proxy["ws-opts"]["path"], "/ws")
        self.assertEqual(proxy["ws-opts"]["headers"]["Host"], "edge.example.com")
        self.assertEqual(proxy["servername"], "edge.example.com")

    def test_vless_missing_security_but_sni_is_tls(self):
        url = "vless://11111111-2222-4333-8444-555555555555@example.com:443?type=tcp&sni=example.com&encryption=none"
        proxy = config.build_proxy(url)
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["servername"], "example.com")


if __name__ == "__main__":
    unittest.main()
