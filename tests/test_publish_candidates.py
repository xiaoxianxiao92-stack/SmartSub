import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.publish_candidates import validate_candidates


class CandidateValidationTests(unittest.TestCase):
    def test_invalid_candidate_is_skipped_without_dropping_valid_candidates(self):
        candidates = [
            {
                "uri": "vless://good@example.com:443",
                "proxy": {"name": "good-node", "type": "vless", "server": "good.example", "port": 443, "uuid": "good"},
            },
            {
                "uri": "vless://bad@example.com:443",
                "proxy": {"name": "bad-node", "type": "vless", "server": "bad.example", "port": 443, "uuid": "bad"},
            },
            {
                "uri": "vless://also-good@example.com:443",
                "proxy": {"name": "also-good-node", "type": "vless", "server": "ok.example", "port": 443, "uuid": "ok"},
            },
        ]

        def mihomo_check(command, **kwargs):
            config = Path(command[-1]).read_text(encoding="utf-8")
            if "bad-node" in config:
                return subprocess.CompletedProcess(command, 1, "", "sensitive endpoint detail")
            return subprocess.CompletedProcess(command, 0, "configuration test is successful", "")

        with patch("scripts.publish_candidates.subprocess.run", side_effect=mihomo_check):
            accepted, rejected = validate_candidates(candidates, Path("/fake/mihomo"))

        self.assertEqual([item["proxy"]["name"] for item in accepted], ["good-node", "also-good-node"])
        self.assertEqual(rejected, [{"index": 2, "reason": "mihomo_config_invalid"}])
        self.assertNotIn("sensitive", repr(rejected))

    def test_validation_timeout_rejects_only_the_timed_out_candidate(self):
        candidates = [
            {"uri": "vless://slow@example.com:443", "proxy": {"name": "slow-node", "type": "vless"}},
            {"uri": "vless://fast@example.com:443", "proxy": {"name": "fast-node", "type": "vless"}},
        ]
        calls = iter([
            subprocess.TimeoutExpired(["mihomo"], 30),
            subprocess.CompletedProcess(["mihomo"], 0, "", ""),
        ])

        with patch("scripts.publish_candidates.subprocess.run", side_effect=lambda *a, **k: next(calls)):
            accepted, rejected = validate_candidates(candidates, Path("/fake/mihomo"))

        self.assertEqual([item["proxy"]["name"] for item in accepted], ["fast-node"])
        self.assertEqual(rejected, [{"index": 1, "reason": "mihomo_validation_timeout"}])


if __name__ == "__main__":
    unittest.main()
