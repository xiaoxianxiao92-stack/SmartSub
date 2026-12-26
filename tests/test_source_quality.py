import unittest

from scripts.source_quality import rank_sources, sample_with_source_cap, source_domain


class SourceQualityTests(unittest.TestCase):
    def test_source_domain_normalizes_host(self):
        self.assertEqual(source_domain("https://Raw.GITHUBUSERCONTENT.com/path"), "raw.githubusercontent.com")

    def test_rank_sources_flags_index_domains_as_risky(self):
        report = {"sources": [
            {"url": "https://raw.githubusercontent.com/a/b/list.txt", "kind": "subscription"},
            {"url": "https://raw.githubusercontent.com/c/d/list.txt", "kind": "subscription"},
            {"url": "https://feeds.example/sub.txt", "kind": "subscription"},
        ]}
        ranking = rank_sources(report)
        raw = next(item for item in ranking["ranked"] if item["domain"] == "raw.githubusercontent.com")
        feed = next(item for item in ranking["ranked"] if item["domain"] == "feeds.example")
        self.assertEqual(raw["risk"], "index_or_non_subscription")
        self.assertEqual(feed["risk"], "diverse")

    def test_source_cap_prevents_one_domain_monopoly(self):
        candidates = [
            {"id": "a", "source_domain": "bad.example"},
            {"id": "b", "source_domain": "bad.example"},
            {"id": "c", "source_domain": "bad.example"},
            {"id": "d", "source_domain": "good.example"},
        ]
        selected = sample_with_source_cap(candidates, 3, max_per_source=1)
        domains = [item["source_domain"] for item in selected]
        self.assertEqual(domains, ["bad.example", "good.example"])


if __name__ == "__main__":
    unittest.main()
