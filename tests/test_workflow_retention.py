import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/fetch.yml"


class WorkflowRetentionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_primary_and_backup_schedules_are_off_the_hour(self):
        self.assertIn('cron: "17 20 * * *"', self.text)
        self.assertIn('cron: "47 20 * * *"', self.text)

    def test_backup_runs_only_when_no_schedule_succeeded_today(self):
        self.assertIn("context.payload.schedule !== backupCron", self.text)
        self.assertIn("run.conclusion === 'success'", self.text)
        self.assertIn("run.created_at.slice(0, 10) === today", self.text)
        self.assertIn("needs.schedule-gate.outputs.run == 'true'", self.text)

    def test_scheduled_runs_are_isolated_and_validation_runs_replace_old_runs(self):
        self.assertIn("group: smartsub-cloud-robot-publish", self.text)
        self.assertIn("cancel-in-progress: false", self.text)
        self.assertIn("cancel-in-progress: ${{ github.event_name != 'schedule' }}", self.text)
        self.assertIn("smartsub-cloud-robot-${{ github.event_name == 'schedule' && 'scheduled' || 'push' }}", self.text)

    def test_fast_acceptance_uses_40_candidates_and_full_schedule_is_unbounded(self):
        self.assertIn("options: [fast, full]", self.text)
        self.assertIn('max_candidates = str(sample) if sample else ("40" if fast else "10000")', self.text)
        self.assertIn("sample not in (0, 3, 4, 5)", self.text)
        self.assertIn('--max-candidates "${{ steps.region_policy.outputs.max_candidates }}"', self.text)

    def test_mihomo_diagnostics_are_bounded_and_artifact_is_retained_briefly(self):
        self.assertIn("diagnostic_sample_size", self.text)
        self.assertIn("diagnostics_enabled=", self.text)
        self.assertIn("Upload redacted Mihomo diagnostics", self.text)
        self.assertIn("retention-days: 3", self.text)
        self.assertIn("--diagnostic-log-dir", self.text)

    def test_recent_collection_cache_is_reused_only_for_fresh_fast_runs(self):
        self.assertIn("actions/cache/restore@v4", self.text)
        self.assertIn("actions/cache/save@v4", self.text)
        self.assertIn("total_seconds() <= 86400", self.text)
        self.assertIn("steps.cache_decision.outputs.reuse != 'true'", self.text)

    def test_destructive_failure_cleanup_steps_are_removed(self):
        self.assertNotIn("Clear stale candidate feed", self.text)
        self.assertNotIn("Clear stale usable feed", self.text)
        self.assertNotIn("Fail closed for formal feed only", self.text)

    def test_realworld_report_cannot_reuse_stale_or_failed_step_output(self):
        self.assertIn("Clear stale real-world report", self.text)
        self.assertIn("rm -f realworld_quality_report.json", self.text)
        self.assertIn('steps.realworld.outcome }}" != "success"', self.text)
        self.assertIn("Skipping real-world report because the real-world step did not succeed.", self.text)

    def test_candidate_and_realworld_pools_publish_only_after_validation(self):
        self.assertIn('--output-yaml "$STAGING_DIR/raw_candidates.yaml"', self.text)
        self.assertIn('./mihomo -t -f "$STAGING_DIR/raw_candidates.yaml"', self.text)
        self.assertIn('install -m 600 "$STAGING_DIR/raw_candidates.yaml" test_nodes_raw_candidates.yaml', self.text)
        self.assertIn('--output-yaml "$STAGING_DIR/realworld.yaml"', self.text)
        self.assertIn('./mihomo -t -f "$STAGING_DIR/realworld.yaml"', self.text)
        self.assertIn('install -m 600 "$STAGING_DIR/realworld.yaml" test_nodes_provisional.yaml', self.text)

    def test_formal_state_and_feeds_are_staged_as_one_admission_result(self):
        self.assertIn('--state "$STAGING_DIR/cloud_robot_state.json"', self.text)
        self.assertIn('--report "$STAGING_DIR/cloud_robot_report.json"', self.text)
        self.assertIn('--formal-yaml "$STAGING_DIR/formal.yaml"', self.text)
        self.assertIn('./mihomo -t -f "$STAGING_DIR/formal.yaml"', self.text)
        self.assertIn('install -m 600 "$STAGING_DIR/formal.yaml" test_nodes.yaml', self.text)
        self.assertIn('install -m 600 "$STAGING_DIR/cloud_robot_state.json" state/cloud_robot_state.json', self.text)

    def test_full_diagnostics_rebuild_candidates_from_the_current_collection(self):
        self.assertIn("RUN_MODE: ${{ inputs.run_mode || 'fast' }}", self.text)
        self.assertIn("COLLECTION_CACHE_REUSED: ${{ steps.cache_decision.outputs.reuse }}", self.text)
        self.assertIn('[ "${RUN_MODE:-fast}" = "fast" ]', self.text)
        self.assertIn('[ "${COLLECTION_CACHE_REUSED:-false}" = "true" ]', self.text)
        self.assertIn("Reusing committed high-quality candidate snapshot for fast diagnostics with a fresh cached collection.", self.text)

    def test_summary_labels_probe_failures_not_startup_failures(self):
        self.assertIn("Mihomo probe failure categories", self.text)
        self.assertNotIn("Mihomo startup failures", self.text)

if __name__ == "__main__":
    unittest.main()
