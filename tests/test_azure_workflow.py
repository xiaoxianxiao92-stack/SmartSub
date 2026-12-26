import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/azure-exit-ssh-fallback.yml"


class AzureExitWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_ssh_secrets_are_required_and_checked(self):
        self.assertIn("Missing AZURE_SSH_HOST", self.text)
        self.assertIn("Missing AZURE_SSH_USER", self.text)
        self.assertIn("Missing AZURE_SSH_KEY", self.text)

    def test_key_is_private_temp_and_host_check_is_strict(self):
        self.assertIn('$RUNNER_TEMP/azure_ed25519', self.text)
        self.assertIn("chmod 600", self.text)
        self.assertIn("StrictHostKeyChecking=yes", self.text)
        self.assertIn("ssh-keyscan", self.text)
        self.assertIn("BatchMode=yes", self.text)

    def test_executor_is_remote_and_artifact_is_bounded(self):
        self.assertIn("azure_exit_executor.py", self.text)
        self.assertIn("--concurrency 2", self.text)
        self.assertIn("--node-budget 90", self.text)
        self.assertIn("actions/upload-artifact@v4", self.text)
        self.assertIn("retention-days: 7", self.text)
        self.assertIn("rm -rf", self.text)
        self.assertIn("smartsub-azure-run", self.text)

    def test_no_resource_creation_or_secret_logging_commands_exist(self):
        self.assertNotIn("az vm", self.text)
        self.assertNotIn("AZURE_SSH_KEY: \n", self.text)
        self.assertNotIn("cat $AZURE_SSH_KEY", self.text)


if __name__ == "__main__":
    unittest.main()
