"""漏洞修复评测报告与看板生成的单元测试。"""

import tempfile
import unittest
from pathlib import Path

from agent.vuln.dashboard import write_dashboard
from agent.vuln.models import VulnEvalResult, VulnStage
from agent.vuln.reporter import build_summary, write_vuln_reports


def _result(sample_id: str, passed: bool, is_false_positive: bool = False, diff_lines: int = 10) -> VulnEvalResult:
    return VulnEvalResult(
        sample_id=sample_id,
        title=f"Sample {sample_id}",
        cwe="CWE-89",
        severity="High",
        is_false_positive=is_false_positive,
        expected_action="no_action_needed" if is_false_positive else "patch_applied",
        actual_action="no_action_needed" if is_false_positive else ("patch_applied" if passed else "failed"),
        pass_at_1=passed,
        pass_within_k=passed,
        attempts_used=1,
        max_retries=3,
        final_stage=VulnStage.NO_ACTION_NEEDED if is_false_positive else (VulnStage.PASSED if passed else VulnStage.RESCAN),
        business_test_passed=None if is_false_positive else passed,
        poc_test_passed=None if is_false_positive else passed,
        rescan_cleared=None if is_false_positive else passed,
        destructive_patch=False,
        diff_lines=diff_lines,
        adoption=passed,
        total_duration_ms=1000,
        prompt_tokens=100,
        completion_tokens=50,
        cost_usd=0.001,
        traces=[],
    )


class VulnDashboardTests(unittest.TestCase):
    def test_summary_metrics(self) -> None:
        results = [
            _result("SQLI-01", True),
            _result("PATH-01", False),
            _result("FP-01", True, is_false_positive=True, diff_lines=0),
        ]
        summary = build_summary(results)
        self.assertEqual(summary["total_samples"], 3)
        self.assertEqual(summary["positive_samples"], 2)
        self.assertEqual(summary["negative_samples"], 1)
        self.assertEqual(summary["repair_pass_at_1_rate_pct"], 50.0)
        self.assertEqual(summary["false_positive_identification_rate_pct"], 100.0)

    def test_writes_reports_and_dashboard(self) -> None:
        results = [_result("SQLI-01", True), _result("FP-01", True, is_false_positive=True, diff_lines=0)]
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            json_path, md_path = write_vuln_reports(output_dir, results, model_name="test-model", use_mock=True)
            dashboard_path = write_dashboard(output_dir, results, model_name="test-model", use_mock=True)
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())
            self.assertTrue(dashboard_path.exists())
            html = dashboard_path.read_text(encoding="utf-8")
            self.assertIn("Vulnerability Repair Agent", html)
            self.assertIn("SQLI-01", html)
            self.assertIn("100", html)


if __name__ == "__main__":
    unittest.main()
