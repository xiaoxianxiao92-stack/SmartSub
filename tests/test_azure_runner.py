import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/azure-exit-runner.yml"
FALLBACK = Path(__file__).resolve().parents[1] / ".github/workflows/azure-exit-ssh-fallback.yml"
VALIDATOR = Path(__file__).resolve().parents[1] / "scripts/validate_azure_report.py"


class AzureRunnerArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = WORKFLOW.read_text(encoding="utf-8")
        cls.fallback = FALLBACK.read_text(encoding="utf-8")
        cls.validator = VALIDATOR.read_text(encoding="utf-8")

    def test_primary_uses_existing_self_hosted_vm_label(self):
        self.assertIn("runs-on: [self-hosted, linux, x64, proxy-id-01]", self.runner)
        self.assertIn('test "$(hostname)" = "proxy-id-01"', self.runner)

    def test_primary_job_is_restricted_to_main_repository_runs(self):
        self.assertIn("github.repository == 'xiaoxianxiao92-stack/SmartSub'", self.runner)
        self.assertIn("github.event_name != 'pull_request'", self.runner)
        self.assertIn("github.ref == 'refs/heads/main'", self.runner)

    def test_primary_executor_preflight_reports_hostname_and_mihomo(self):
        self.assertIn("Verify executor identity", self.runner)
        self.assertIn("Prepare Mihomo and collect executor diagnostics", self.runner)

    def test_primary_bootstraps_mihomo_without_sudo(self):
        self.assertIn("Prepare Mihomo and collect executor diagnostics", self.runner)
        self.assertIn("python3 scripts/download_mihomo.py", self.runner)
        self.assertIn("$HOME/.smartsub/bin/mihomo", self.runner)
        self.assertIn("sha256sum", self.runner)

    def test_primary_is_scheduled_and_artifact_bounded(self):
        self.assertIn('cron: "27 21 * * *"', self.runner)
        self.assertIn("actions/upload-artifact@v4", self.runner)
        self.assertIn("retention-days: 7", self.runner)

    def test_ssh_fallback_has_no_schedule_and_requires_secrets(self):
        self.assertNotIn("schedule:", self.fallback)
        self.assertIn("AZURE_SSH_HOST", self.fallback)
        self.assertIn("AZURE_SSH_USER", self.fallback)
        self.assertIn("AZURE_SSH_KEY", self.fallback)

    def test_validator_rejects_baseline_confusion(self):
        self.assertIn("candidate exit matches Azure baseline", self.validator)
        self.assertIn("executor identity mismatch", self.validator)


if __name__ == "__main__":
    unittest.main()
