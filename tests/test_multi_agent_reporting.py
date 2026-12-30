"""M2 报告与看板聚合测试：审查发现三态统计与各审查 Agent 精确率。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path

from agent.vuln.dashboard import write_dashboard
from agent.vuln.models import VulnEvalResult, VulnStage
from agent.vuln.reporter import build_summary, print_vuln_summary, write_vuln_reports


def _result(sample_id: str, passed: bool) -> VulnEvalResult:
    return VulnEvalResult(
        sample_id=sample_id,
        title=f"Sample {sample_id}",
        cwe="CWE-22",
        severity="High",
        is_false_positive=False,
        expected_action="patch_applied",
        actual_action="patch_applied" if passed else "failed",
        pass_at_1=passed,
        pass_within_k=passed,
        attempts_used=1 if passed else 3,
        max_retries=3,
        final_stage=VulnStage.PASSED if passed else VulnStage.REVIEW_VERIFICATION,
        business_test_passed=passed,
        poc_test_passed=passed,
        rescan_cleared=passed,
        destructive_patch=False,
        diff_lines=10,
        adoption=passed,
        total_duration_ms=1000,
        prompt_tokens=100,
        completion_tokens=50,
        cost_usd=0.001,
    )


def _finding(round_no: int, agent: str, status: str, summary: str, kind: str = "security_test") -> dict:
    return {
        "round": round_no,
        "finding_id": f"{agent}-{round_no}",
        "source_agent": agent,
        "file_path": "src/main/java/com/example/security/A.java",
        "line": 10,
        "summary": summary,
        "severity": "high",
        "evidence": "evidence",
        "reproduction": "repro",
        "suggested_fix": "fix",
        "status": status,
        "verification_kind": kind,
        "verification_test_fqcn": "com.example.security.ReviewTest",
        "verification_test_code": "class ReviewTest {}",
        "verification_cwe": "CWE-22",
        "verification_rule_id": "",
        "verdict_reason": f"verdict-{status}",
    }


class MultiAgentReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.results = [
            replace(
                _result("PATH-01", True),
                review_rounds=2,
                review_verified_count=1,
                review_advisory_count=1,
                review_rejected_count=1,
                review_findings=[
                    _finding(1, "security_semantic", "verified", "absolute path bypass"),
                    _finding(1, "adversarial_poc", "advisory", "could tighten error message", kind="none"),
                    _finding(2, "security_semantic", "rejected", "absolute path bypass"),
                ],
            ),
            replace(
                _result("SSRF-01", False),
                needs_human=True,
                review_rounds=1,
                review_verified_count=1,
                review_findings=[
                    _finding(1, "adversarial_poc", "verified", "IPv6 loopback bypass"),
                ],
                review_agent_errors=["regression_compatibility: Invalid review JSON response"],
            ),
        ]

    def test_summary_aggregates_review_findings_and_reviewer_precision(self) -> None:
        summary = build_summary(self.results)

        self.assertEqual(summary["review_rounds_total"], 3)
        self.assertEqual(summary["review_total_findings"], 4)
        self.assertEqual(summary["review_verified_count"], 2)
        self.assertEqual(summary["review_advisory_count"], 1)
        self.assertEqual(summary["review_rejected_count"], 1)
        self.assertEqual(summary["review_verified_rate_pct"], 50.0)
        self.assertEqual(summary["review_parse_error_count"], 1)
        self.assertEqual(summary["needs_human_count"], 1)

        security = summary["reviewer_stats"]["security_semantic"]
        self.assertEqual(security["proposed"], 2)
        self.assertEqual(security["verified"], 1)
        self.assertEqual(security["advisory"], 0)
        self.assertEqual(security["rejected"], 1)
        self.assertEqual(security["precision_pct"], 50.0)

        adversarial = summary["reviewer_stats"]["adversarial_poc"]
        self.assertEqual(adversarial["proposed"], 2)
        self.assertEqual(adversarial["verified"], 1)
        self.assertEqual(adversarial["advisory"], 1)
        self.assertEqual(adversarial["rejected"], 0)
        self.assertEqual(adversarial["precision_pct"], 50.0)

    def test_single_agent_summary_has_zero_review_metrics(self) -> None:
        summary = build_summary([_result("SQLI-01", True)])
        self.assertEqual(summary["review_rounds_total"], 0)
        self.assertEqual(summary["review_total_findings"], 0)
        self.assertEqual(summary["reviewer_stats"], {})
        self.assertEqual(summary["needs_human_count"], 0)

    def test_reports_include_review_sections_only_when_review_ran(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            json_path, md_path = write_vuln_reports(output_dir, self.results, model_name="test", use_mock=True)
            md = md_path.read_text(encoding="utf-8")
            self.assertIn("## Multi-Agent Review", md)
            self.assertIn("### Reviewer Precision", md)
            self.assertIn("`security_semantic`", md)
            self.assertIn("`adversarial_poc`", md)
            self.assertIn("Needs Human Review", md)
            self.assertIn("absolute path bypass", md)

            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["review_verified_count"], 2)
            self.assertEqual(payload["results"][0]["review_rounds"], 2)
            self.assertEqual(payload["results"][0]["review_findings"][0]["round"], 1)
            self.assertEqual(payload["results"][0]["review_findings"][0]["status"], "verified")
            self.assertTrue(payload["results"][1]["needs_human"])

            single_json, single_md = write_vuln_reports(
                output_dir, [_result("SQLI-01", True)], model_name="test", use_mock=True, report_stem="single"
            )
            self.assertNotIn("## Multi-Agent Review", single_md.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(single_json.read_text(encoding="utf-8"))["summary"]["review_rounds_total"], 0)

    def test_console_summary_prints_review_stats(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            print_vuln_summary(self.results, Path("r.json"), Path("r.md"))
        output = buffer.getvalue()
        self.assertIn("Multi-Agent Review: rounds=3", output)
        self.assertIn("security_semantic", output)
        self.assertIn("precision=50.0%", output)

    def test_dashboard_embeds_review_fields_and_stage_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = write_dashboard(Path(tmp), self.results, model_name="test", use_mock=True)
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("reviewRounds", html)
            self.assertIn("needsHuman", html)
            self.assertIn("review_verification", html)
            self.assertIn("审查复核未通过/需人工", html)
            self.assertIn("PATH-01", html)


if __name__ == "__main__":
    unittest.main()
