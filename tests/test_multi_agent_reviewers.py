"""M2 审查 Agent 单元测试：JSON 解析、并行面板、失败隔离与 Mock 夹具。"""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from agent.llm_client import LLMResponse
from agent.multi_agent.models import ReviewAgentOutput, ReviewRequest
from agent.multi_agent.prompts import build_review_prompt
from agent.multi_agent.reviewers import (
    REVIEWER_SPECS,
    FixtureReviewAgent,
    LLMReviewAgent,
    ReviewAgent,
    ReviewPanel,
    build_fixture_review_panel,
    build_llm_review_panel,
    parse_review_findings,
)
from agent.vuln.alert_parser import load_samples
from agent.vuln.state import FindingStatus


def _sample():
    return load_samples(
        project_dir=Path(__file__).resolve().parents[1] / "target-java-app",
        sample_filter="SQLI-01",
    )[0]


def _request(sample) -> ReviewRequest:
    return ReviewRequest(
        sample=sample,
        alert=sample.alert,
        template=None,
        original_source="class A { void f(String x) {} }",
        candidate_source="class A { void f(String x) { } }",
        candidate_diff="--- a/A.java\n+++ b/A.java",
    )


class ParseReviewFindingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = _sample()
        self.spec = REVIEWER_SPECS[0]

    def test_no_finding_prefix_returns_empty_and_parse_ok(self) -> None:
        findings, parse_ok = parse_review_findings("NO_FINDING: candidate is complete", self.spec, self.sample)
        self.assertEqual(findings, [])
        self.assertTrue(parse_ok)

    def test_empty_findings_json_is_valid(self) -> None:
        findings, parse_ok = parse_review_findings('{"findings": []}', self.spec, self.sample)
        self.assertEqual(findings, [])
        self.assertTrue(parse_ok)

    def test_parses_nested_verification_and_fills_defaults(self) -> None:
        raw = json.dumps(
            {
                "findings": [
                    {
                        "finding_id": "bypass-1",
                        "line": "17",
                        "summary": "OR payload still bypasses the allowlist",
                        "severity": "HIGH",
                        "evidence": "input is concatenated",
                        "verification": {
                            "kind": "security_test",
                            "test_fqcn": "com.example.security.SqlReviewTest",
                            "test_code": "class SqlReviewTest {}",
                            "cwe": "CWE-89",
                        },
                    }
                ]
            }
        )
        findings, parse_ok = parse_review_findings(f"Here is my result:\n{raw}\nDone.", self.spec, self.sample)
        self.assertTrue(parse_ok)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.finding_id, "bypass-1")
        self.assertEqual(finding.source_agent, "security_semantic")
        self.assertEqual(finding.file_path, self.sample.source_file)
        self.assertEqual(finding.line, 17)
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.status, FindingStatus.ADVISORY)
        self.assertEqual(finding.verification_kind, "security_test")
        self.assertEqual(finding.verification_test_fqcn, "com.example.security.SqlReviewTest")
        self.assertEqual(finding.verification_cwe, "CWE-89")

    def test_normalizes_invalid_kind_severity_and_duplicate_ids(self) -> None:
        raw = json.dumps(
            {
                "findings": [
                    {"finding_id": "same", "summary": "first", "severity": "critical", "verification": {"kind": "magic"}},
                    {"finding_id": "same", "summary": "second"},
                    {"summary": ""},
                    "not-an-object",
                ]
            }
        )
        findings, parse_ok = parse_review_findings(raw, self.spec, self.sample)
        self.assertTrue(parse_ok)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].verification_kind, "none")
        self.assertNotEqual(findings[0].finding_id, findings[1].finding_id)
        self.assertEqual(findings[1].finding_id, f"{self.spec.name}-2")

    def test_malformed_or_wrong_shape_is_parse_failure(self) -> None:
        for raw in ["", "not json", '{"not_findings": []}', '{"findings": "oops"}', "[1, 2]"]:
            findings, parse_ok = parse_review_findings(raw, self.spec, self.sample)
            self.assertEqual(findings, [])
            self.assertFalse(parse_ok, raw)


class _FakeReviewLLM:
    def __init__(self, response: LLMResponse | Exception) -> None:
        self.response = response
        self.calls: list[dict[str, str]] = []

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        self.calls.append({"system": system_prompt, "user": user_prompt, "target": target_class})
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class LLMReviewAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = _sample()
        self.spec = REVIEWER_SPECS[0]
        self.request = _request(self.sample)

    def test_valid_llm_json_is_parsed_with_tokens(self) -> None:
        llm = _FakeReviewLLM(
            LLMResponse(
                code='{"findings": [{"summary": "issue", "verification": {"kind": "none"}}]}',
                prompt_tokens=333,
                completion_tokens=44,
            )
        )
        agent = LLMReviewAgent(self.spec, llm)
        output = agent.review(self.request)
        self.assertTrue(output.parse_ok)
        self.assertEqual(output.agent, "security_semantic")
        self.assertEqual(output.prompt_tokens, 333)
        self.assertEqual(output.completion_tokens, 44)
        self.assertEqual(len(output.findings), 1)
        self.assertIn("Candidate Patch", llm.calls[0]["user"])
        self.assertIn("Output Contract", llm.calls[0]["user"])
        self.assertEqual(llm.calls[0]["target"], "SQLI-01:security_semantic")

    def test_llm_exception_is_isolated_as_parse_failure(self) -> None:
        agent = LLMReviewAgent(self.spec, _FakeReviewLLM(RuntimeError("timeout")))
        output = agent.review(self.request)
        self.assertFalse(output.parse_ok)
        self.assertEqual(output.findings, [])
        self.assertIn("timeout", output.error)

    def test_invalid_json_response_is_parse_failure(self) -> None:
        agent = LLMReviewAgent(self.spec, _FakeReviewLLM(LLMResponse(code="### not json", prompt_tokens=1, completion_tokens=1)))
        output = agent.review(self.request)
        self.assertFalse(output.parse_ok)
        self.assertEqual(output.findings, [])

    def test_prefers_raw_text_when_code_extraction_truncated_json(self) -> None:
        raw = '{"findings": [{"summary": "raw json finding", "verification": {"kind": "none"}}]}'
        llm = _FakeReviewLLM(LLMResponse(code="{truncated", prompt_tokens=1, completion_tokens=1, raw_text=raw))
        output = LLMReviewAgent(self.spec, llm).review(self.request)
        self.assertTrue(output.parse_ok)
        self.assertEqual(len(output.findings), 1)
        self.assertEqual(output.findings[0].summary, "raw json finding")


class _BarrierAgent(ReviewAgent):
    def __init__(self, spec, barrier: threading.Barrier, counter: list[int], lock: threading.Lock) -> None:
        super().__init__(spec)
        self.barrier = barrier
        self.counter = counter
        self.lock = lock

    def review(self, request: ReviewRequest) -> ReviewAgentOutput:
        self.barrier.wait(timeout=3)
        with self.lock:
            self.counter[0] += 1
            order = self.counter[0]
        time.sleep(0.01)
        return ReviewAgentOutput(
            agent=self.name,
            findings=[parse_review_findings('{"findings": []}', self.spec, request.sample)[0]],
            prompt_tokens=10,
            completion_tokens=5,
            parse_ok=True,
        )


class _CrashingAgent(ReviewAgent):
    def review(self, request: ReviewRequest) -> ReviewAgentOutput:
        raise RuntimeError("agent exploded")


class ReviewPanelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = _sample()
        self.request = _request(self.sample)

    def test_agents_run_in_parallel_and_preserve_order(self) -> None:
        barrier = threading.Barrier(len(REVIEWER_SPECS))
        counter = [0]
        lock = threading.Lock()
        agents = [_BarrierAgent(spec, barrier, counter, lock) for spec in REVIEWER_SPECS]
        panel = ReviewPanel(agents, max_workers=len(REVIEWER_SPECS))
        output = panel.review(self.request)
        self.assertEqual([item.agent for item in output.outputs], [spec.name for spec in REVIEWER_SPECS])
        self.assertEqual(counter[0], len(REVIEWER_SPECS))
        self.assertEqual(output.prompt_tokens, 30)
        self.assertEqual(output.completion_tokens, 15)
        self.assertTrue(all(item.parse_ok for item in output.outputs))

    def test_crashing_agent_does_not_break_other_agents(self) -> None:
        class _HealthyAgent(ReviewAgent):
            def review(self, request: ReviewRequest) -> ReviewAgentOutput:
                return ReviewAgentOutput(agent=self.name, findings=[], parse_ok=True)

        panel = ReviewPanel([_CrashingAgent(REVIEWER_SPECS[0]), _HealthyAgent(REVIEWER_SPECS[1])])
        output = panel.review(self.request)
        self.assertEqual(len(output.outputs), 2)
        self.assertFalse(output.outputs[0].parse_ok)
        self.assertIn("agent exploded", output.outputs[0].error)
        self.assertTrue(output.outputs[1].parse_ok)

    def test_single_worker_panel_runs_sequentially(self) -> None:
        count = [0]

        class _CountingAgent(ReviewAgent):
            def review(self, request: ReviewRequest) -> ReviewAgentOutput:
                count[0] += 1
                return ReviewAgentOutput(agent=self.name, findings=[], parse_ok=True)

        panel = ReviewPanel([_CountingAgent(spec) for spec in REVIEWER_SPECS], max_workers=1)
        output = panel.review(self.request)
        self.assertEqual(count[0], len(REVIEWER_SPECS))
        self.assertEqual(len(output.findings), 0)


class FixtureReviewAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = _sample()
        self.request = _request(self.sample)

    def test_missing_fixture_means_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            panel = build_fixture_review_panel(fixtures_dir=Path(tmp))
            output = panel.review(self.request)
            self.assertEqual(output.findings, [])
            self.assertTrue(all(item.parse_ok for item in output.outputs))

    def test_reads_agent_specific_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample_dir = Path(tmp) / self.sample.sample_id
            sample_dir.mkdir(parents=True)
            (sample_dir / "security_semantic.json").write_text(
                json.dumps({"findings": [{"summary": "found by fixture", "verification": {"kind": "none"}}]}),
                encoding="utf-8",
            )
            panel = build_fixture_review_panel(fixtures_dir=Path(tmp))
            output = panel.review(self.request)
            self.assertEqual(len(output.findings), 1)
            self.assertEqual(output.findings[0].source_agent, "security_semantic")
            self.assertEqual(output.findings[0].summary, "found by fixture")
            self.assertEqual(
                [item.agent for item in output.outputs],
                ["security_semantic", "regression_compatibility", "adversarial_poc"],
            )


class BuildPanelTests(unittest.TestCase):
    def test_build_llm_panel_uses_all_reviewer_specs(self) -> None:
        llm = _FakeReviewLLM(LLMResponse(code='{"findings": []}', prompt_tokens=5, completion_tokens=2))
        panel = build_llm_review_panel(llm)
        output = panel.review(_request(_sample()))
        self.assertEqual(len(panel.agents), 3)
        self.assertEqual([item.agent for item in output.outputs], [spec.name for spec in REVIEWER_SPECS])
        self.assertTrue(all(isinstance(agent, LLMReviewAgent) for agent in panel.agents))
        self.assertEqual(output.prompt_tokens, 15)

    def test_review_prompt_contains_tests_and_template_sections(self) -> None:
        sample = _sample()
        request = ReviewRequest(
            sample=sample,
            alert=sample.alert,
            template=None,
            original_source="orig",
            candidate_source="candidate",
            candidate_diff="diff",
            business_test_code="class BusinessTest {}",
            security_test_code="class SecurityTest {}",
        )
        prompt = build_review_prompt(request, REVIEWER_SPECS[2])
        self.assertIn("Adversarial PoC Reviewer", prompt)
        self.assertIn("class BusinessTest", prompt)
        self.assertIn("class SecurityTest", prompt)
        self.assertIn("Existing Business Regression Test", prompt)
        self.assertIn("Existing Security PoC Test", prompt)


if __name__ == "__main__":
    unittest.main()
