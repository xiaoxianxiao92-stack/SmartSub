import socket
import unittest
from unittest.mock import Mock, patch

from scripts.super_collector import (
    is_subscription_candidate,
    normalize_url,
    public_https_url,
    redact_candidate_url,
    SuperCollector,
)


class SuperCollectorUrlTests(unittest.TestCase):
    @patch("scripts.super_collector.socket.getaddrinfo")
    def test_public_https_hostname_allowed(self, resolver):
        resolver.return_value = [(None, None, None, None, ("8.8.8.8", 443))]
        self.assertTrue(public_https_url("https://example.com/sub"))

    @patch("scripts.super_collector.socket.getaddrinfo")
    def test_private_dns_result_rejected(self, resolver):
        resolver.return_value = [(None, None, None, None, ("127.0.0.1", 443))]
        self.assertFalse(public_https_url("https://example.com/sub"))

    def test_local_and_non_https_rejected(self):
        self.assertFalse(public_https_url("http://example.com/sub"))
        self.assertFalse(public_https_url("https://localhost/sub"))
        self.assertFalse(public_https_url("https://127.0.0.1/sub"))

    @patch("scripts.super_collector.socket.getaddrinfo")
    def test_subscription_candidate_requires_public_https(self, resolver):
        resolver.return_value = [(None, None, None, None, ("1.1.1.1", 443))]
        self.assertTrue(is_subscription_candidate("https://example.com/subscribe"))
        self.assertFalse(is_subscription_candidate("https://example.com/logo.png"))

    def test_raw_github_readme_is_not_a_subscription(self):
        with patch("scripts.super_collector.socket.getaddrinfo") as resolver:
            resolver.return_value = [(None, None, None, None, ("185.199.108.133", 443))]
            self.assertFalse(is_subscription_candidate("https://raw.githubusercontent.com/example/repo/main/README.md"))

    @patch("scripts.super_collector.socket.getaddrinfo")
    def test_duckduckgo_redirect_unwraps_target(self, resolver):
        resolver.return_value = [(None, None, None, None, ("8.8.8.8", 443))]
        from scripts.super_collector import SuperCollector
        links = SuperCollector.page_links(
            'https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fsubscribe',
            'https://html.duckduckgo.com/html/',
        )
        self.assertEqual(links, ['https://example.com/subscribe'])

    def test_normalize_relative_link(self):
        self.assertEqual(
            normalize_url("/sub/all.txt", "https://example.com/page"),
            "https://example.com/sub/all.txt",
        )
        self.assertEqual(normalize_url("http://example.com/sub"), "")

    def test_candidate_log_redaction_hides_credentials_and_query(self):
        self.assertEqual(
            redact_candidate_url("https://user:pass@example.com/sub?token=secret"),
            "https://[REDACTED]@example.com/sub?[REDACTED]",
        )

    def test_balanced_ipv6_brackets_are_preserved(self):
        self.assertEqual(
            normalize_url("https://[2001:db8::1]:8443/subscribe"),
            "https://[2001:db8::1]:8443/subscribe",
        )

    def test_markdown_trailing_parenthesis_and_period_are_removed(self):
        self.assertEqual(
            normalize_url("https://example.com/subscribe)."),
            "https://example.com/subscribe",
        )

    def test_malformed_ipv6_bracket_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_url("https://[2001:db8::1/subscribe")

    def test_github_discovery_continues_after_malformed_candidate(self):
        collector = SuperCollector(max_repos=1, browser_fallback=False)
        search_response = Mock(status_code=200)
        search_response.json.return_value = {
            "items": [{
                "full_name": "owner/repo",
                "default_branch": "main",
                "html_url": "https://github.com/owner/repo",
            }]
        }
        tree_response = Mock(status_code=404)
        collector.session.get = Mock(side_effect=[search_response, tree_response])
        readme = "https://[2001:db8::1/subscribe https://example.com/subscribe"
        with patch.object(collector, "fetch_page", return_value=readme), \
             patch("scripts.super_collector.public_https_url", return_value=True), \
             patch("scripts.super_collector.is_subscription_candidate", return_value=True), \
             patch("scripts.super_collector.time.sleep"):
            collector.github_discovery()
        self.assertIn("https://example.com/subscribe", collector.sources)
        self.assertEqual(collector.stats["candidate_rejections"], 1)

    def test_gitlab_discovery_continues_after_malformed_candidate(self):
        collector = SuperCollector(max_repos=1, browser_fallback=False)
        search_response = Mock(status_code=200)
        search_response.json.return_value = [{
            "id": 123,
            "path_with_namespace": "owner/project",
            "default_branch": "main",
            "web_url": "https://gitlab.com/owner/project",
        }]
        tree_response = Mock(status_code=404)
        collector.session.get = Mock(side_effect=[search_response, tree_response])
        readme = "https://[2001:db8::1/subscribe https://example.com/subscribe"
        with patch.object(collector, "fetch_page", return_value=readme), \
             patch("scripts.super_collector.public_https_url", return_value=True), \
             patch("scripts.super_collector.is_subscription_candidate", return_value=True), \
             patch("scripts.super_collector.time.sleep"):
            collector.gitlab_discovery()
        self.assertIn("https://example.com/subscribe", collector.sources)
        self.assertEqual(collector.stats["candidate_rejections"], 1)


if __name__ == "__main__":
    unittest.main()
