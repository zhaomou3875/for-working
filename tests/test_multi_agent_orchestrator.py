"""M2 主流程集成测试：用脚本化 LLM 与假适配器验证审查→验证→统一修复→预算耗尽。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent.adapters.base import LanguageAdapter, PocProfile
from agent.config import AgentConfig
from agent.llm_client import LLMResponse
from agent.models import CoverageStats, TestFailureDetail
from agent.multi_agent.models import ReviewAgentOutput
from agent.multi_agent.reviewers import (
    REVIEWER_SPECS,
    FixtureReviewAgent,
    ReviewAgent,
    ReviewPanel,
    build_fixture_review_panel,
)
from agent.vuln.models import VulnStage
from agent.vuln.orchestrator import VulnRepairOrchestrator
from agent.vuln.state import FindingStatus, ReviewFinding

SOURCE_FILE = "src/main/java/com/example/security/FakeService.java"
FQCN = "com.example.security.FakeService"

ORIGINAL_SOURCE = """package com.example.security;

import java.io.IOException;

public class FakeService {
    public String readFile(String fileName) throws IOException {
        // ORIGINAL vulnerable implementation
        return fileName;
    }
}
"""

FLAWED_SOURCE = """package com.example.security;

import java.io.IOException;

public class FakeService {
    public String readFile(String fileName) throws IOException {
        // FLAWED candidate: passes the four gates but misses a bypass
        if (fileName == null) {
            throw new SecurityException("null");
        }
        return fileName;
    }
}
"""

SAFE_SOURCE = """package com.example.security;

import java.io.IOException;

public class FakeService {
    public String readFile(String fileName) throws IOException {
        // SAFE unified fix
        if (fileName == null || fileName.contains("..")) {
            throw new SecurityException("blocked");
        }
        return fileName;
    }
}
"""

REVIEW_TEST_FQCN = "com.example.security.FakeServiceReviewTest"
REVIEW_TEST_CODE = """package com.example.security;

class FakeServiceReviewTest {
}
"""

VALID_REVIEW_FIXTURE = {
    "findings": [
        {
            "finding_id": "bypass-1",
            "line": 8,
            "summary": "guard can still be bypassed with an absolute path",
            "severity": "high",
            "evidence": "only null is rejected",
            "reproduction": "readFile(\"/etc/passwd\")",
            "suggested_fix": "validate containment against the base directory",
            "verification": {
                "kind": "security_test",
                "test_fqcn": REVIEW_TEST_FQCN,
                "test_code": REVIEW_TEST_CODE,
                "cwe": "CWE-22",
            },
        }
    ]
}

ADVISORY_REVIEW_FIXTURE = {
    "findings": [
        {
            "finding_id": "nit-1",
            "summary": "consider a clearer variable name",
            "severity": "low",
            "verification": {"kind": "none"},
        }
    ]
}


class ScriptedAdapter(LanguageAdapter):
    language = "fake"
    poc_profile = PocProfile(
        language_label="Fake",
        framework="FakeTest",
        file_extension=".java",
        test_root="src/test/java",
        code_fence="java",
        tag_annotation="@Tag(\"security-poc\")",
    )

    def __init__(self, project_dir: Path) -> None:
        self.project_dir = project_dir
        self.compile_calls = 0
        self.poc_calls: list[str] = []
        self.sast_calls: list[tuple[str | None, str | None]] = []

    def _current_source(self) -> str:
        return (self.project_dir / SOURCE_FILE).read_text(encoding="utf-8")

    @classmethod
    def detect(cls, project_dir: Path) -> bool:
        return True

    def compile_or_syntax_check(self) -> tuple:
        self.compile_calls += 1
        return True, [], "compile ok"

    def run_tests(self, test_fqcn: str, target_fqcn: str) -> tuple:
        return True, [], CoverageStats(), "business PASS"

    def run_sast(
        self,
        source_path: Path,
        source_code: str,
        *,
        cwe: str | None = None,
        rule_id: str | None = None,
    ) -> list:
        self.sast_calls.append((cwe, rule_id))
        return []

    def run_poc(self, test_fqcn: str, target_fqcn: str) -> tuple:
        self.poc_calls.append(test_fqcn)
        if "ReviewTest" in test_fqcn:
            if "FLAWED" in self._current_source():
                return (
                    False,
                    [
                        TestFailureDetail(
                            "FakeServiceReviewTest",
                            "bypass",
                            "AssertionError",
                            "expected SecurityException for /etc/passwd",
                            "trace",
                        )
                    ],
                    CoverageStats(),
                    "FAIL",
                )
            return True, [], CoverageStats(), "PASS"
        return True, [], CoverageStats(), "PASS"

    def sandbox(self):
        return None


class ScriptedRepairLLM:
    def __init__(self, codes: list[str]) -> None:
        self.codes = list(codes)
        self.calls: list[dict[str, object]] = []

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        self.calls.append(
            {
                "attempt": attempt,
                "system": system_prompt,
                "user": user_prompt,
                "target": target_class,
            }
        )
        code = self.codes.pop(0)
        return LLMResponse(code=code, prompt_tokens=100, completion_tokens=50)


class TokenReviewAgent(ReviewAgent):
    def __init__(self, spec, finding: ReviewFinding | None = None, parse_ok: bool = True) -> None:
        super().__init__(spec)
        self.finding = finding
        self.parse_ok = parse_ok

    def review(self, request) -> ReviewAgentOutput:
        findings = [self.finding] if self.finding is not None else []
        return ReviewAgentOutput(
            agent=self.name,
            findings=findings,
            prompt_tokens=50,
            completion_tokens=20,
            parse_ok=self.parse_ok,
            error="" if self.parse_ok else "bad json",
        )


class MultiAgentOrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project_dir = self.root / "project"
        self.source_path = self.project_dir / SOURCE_FILE
        self.source_path.parent.mkdir(parents=True, exist_ok=True)
        self.source_path.write_text(ORIGINAL_SOURCE, encoding="utf-8")
        self.baseline_dir = self.root / "baseline"
        baseline_source = self.baseline_dir / SOURCE_FILE
        baseline_source.parent.mkdir(parents=True, exist_ok=True)
        baseline_source.write_text(ORIGINAL_SOURCE, encoding="utf-8")
        self.dataset_path = self.root / "dataset.json"
        self.dataset_path.write_text(
            json.dumps(
                {
                    "version": "test",
                    "samples": [
                        {
                            "sample_id": "FAKE-01",
                            "title": "Fake path traversal",
                            "cwe": "CWE-22",
                            "owasp": "A01:2021",
                            "severity": "High",
                            "source_file": SOURCE_FILE,
                            "fqcn": FQCN,
                            "alert": {
                                "rule_id": "java/security/path-traversal",
                                "line": 8,
                                "message": "unescaped filename",
                            },
                            "is_false_positive": False,
                            "business_test": "com.example.security.FakeServiceBusinessTest",
                            "security_test": "com.example.security.FakeServiceSecurityTest",
                            "root_cause": "missing containment check",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _config(self, max_retries: int = 3, use_mock: bool = False) -> AgentConfig:
        return AgentConfig(
            project_dir=self.project_dir,
            output_dir=self.root / "reports",
            max_retries=max_retries,
            use_mock=use_mock,
        )

    def _fixture_review_dir(self, fixtures: dict[str, object]) -> Path:
        review_dir = self.root / "reviews"
        sample_dir = review_dir / "FAKE-01"
        sample_dir.mkdir(parents=True, exist_ok=True)
        for agent, payload in fixtures.items():
            text = payload if isinstance(payload, str) else json.dumps(payload)
            (sample_dir / f"{agent}.json").write_text(text, encoding="utf-8")
        return review_dir

    def _orchestrator(
        self,
        *,
        codes: list[str],
        fixtures: dict[str, object] | None = None,
        max_retries: int = 3,
        multi_agent: bool = True,
        review_panel: ReviewPanel | None = None,
        use_mock: bool = False,
        restore_after_run: bool = False,
    ) -> tuple[VulnRepairOrchestrator, ScriptedAdapter, ScriptedRepairLLM]:
        adapter = ScriptedAdapter(self.project_dir)
        llm = ScriptedRepairLLM(codes)
        if review_panel is None and multi_agent:
            review_dir = self._fixture_review_dir(fixtures or {})
            review_panel = build_fixture_review_panel(fixtures_dir=review_dir)
        orchestrator = VulnRepairOrchestrator(
            self._config(max_retries=max_retries, use_mock=use_mock),
            dataset_path=self.dataset_path,
            baseline_dir=self.baseline_dir,
            restore_after_run=restore_after_run,
            use_templates=False,
            llm_client=llm,
            multi_agent=multi_agent,
            review_panel=review_panel,
            adapter=adapter,
        )
        return orchestrator, adapter, llm

    def test_verified_review_issue_triggers_unified_fix_and_second_review(self) -> None:
        orchestrator, adapter, llm = self._orchestrator(
            codes=[FLAWED_SOURCE, SAFE_SOURCE],
            fixtures={"security_semantic": VALID_REVIEW_FIXTURE},
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertFalse(result.pass_at_1)
        self.assertEqual(result.attempts_used, 2)
        self.assertEqual(result.final_stage, VulnStage.PASSED)
        self.assertFalse(result.needs_human)
        self.assertEqual(result.review_rounds, 2)
        self.assertEqual(result.review_verified_count, 1)
        self.assertEqual(result.review_rejected_count, 1)
        self.assertEqual(result.review_advisory_count, 0)
        self.assertEqual(len(result.review_findings), 2)
        self.assertEqual([trace.stage_reached for trace in result.traces], [VulnStage.REVIEW_VERIFICATION, VulnStage.PASSED])
        self.assertEqual(result.traces[0].review_verified_count, 1)
        self.assertEqual(result.traces[1].review_verified_count, 0)
        self.assertEqual(result.traces[1].review_rejected_count, 1)
        self.assertEqual(len(llm.calls), 2)
        self.assertIn("Verified Issues", str(llm.calls[1]["user"]))
        self.assertIn("guard can still be bypassed", str(llm.calls[1]["user"]))
        self.assertIn("FLAWED", str(llm.calls[1]["user"]))
        self.assertIn("SAFE", self.source_path.read_text(encoding="utf-8"))
        review_test_path = adapter.test_source_path(REVIEW_TEST_FQCN)
        self.assertFalse(review_test_path.exists())
        self.assertEqual(result.repair_state["round"], 2)
        self.assertEqual(result.repair_state["budget_left"], 1)
        self.assertIn("SAFE", result.repair_state["candidate_diff"])
        self.assertEqual(set(result.repair_state["gate_results"]), {"compile", "business_regression", "rescan", "poc_verification"})
        self.assertIn(REVIEW_TEST_FQCN, adapter.poc_calls)

    def test_budget_exhausted_with_verified_issue_goes_needs_human_and_restores_source(self) -> None:
        orchestrator, adapter, _ = self._orchestrator(
            codes=[FLAWED_SOURCE],
            fixtures={"security_semantic": VALID_REVIEW_FIXTURE},
            max_retries=1,
        )
        result = orchestrator.run()[0]

        self.assertFalse(result.pass_within_k)
        self.assertTrue(result.needs_human)
        self.assertEqual(result.final_stage, VulnStage.REVIEW_VERIFICATION)
        self.assertEqual(result.actual_action, "failed")
        self.assertEqual(result.attempts_used, 1)
        self.assertEqual(result.max_retries, 1)
        self.assertEqual(result.review_rounds, 1)
        self.assertEqual(result.review_verified_count, 1)
        self.assertFalse(result.adoption)
        self.assertTrue(result.traces[0].needs_human)
        self.assertFalse(result.traces[0].passed)
        self.assertIn("ORIGINAL", self.source_path.read_text(encoding="utf-8"))
        self.assertFalse(adapter.test_source_path(REVIEW_TEST_FQCN).exists())

    def test_advisory_finding_does_not_block_acceptance(self) -> None:
        orchestrator, adapter, llm = self._orchestrator(
            codes=[FLAWED_SOURCE],
            fixtures={"regression_compatibility": ADVISORY_REVIEW_FIXTURE},
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertTrue(result.pass_at_1)
        self.assertEqual(result.attempts_used, 1)
        self.assertEqual(len(llm.calls), 1)
        self.assertEqual(result.review_rounds, 1)
        self.assertEqual(result.review_advisory_count, 1)
        self.assertEqual(result.review_verified_count, 0)
        self.assertEqual(result.review_rejected_count, 0)
        self.assertEqual(result.final_stage, VulnStage.PASSED)
        self.assertFalse(result.needs_human)
        self.assertEqual(result.review_findings[0]["status"], FindingStatus.ADVISORY.value)
        self.assertIn("FLAWED", self.source_path.read_text(encoding="utf-8"))

    def test_single_agent_mode_skips_review_panel_and_keeps_result_fields_empty(self) -> None:
        orchestrator, adapter, llm = self._orchestrator(
            codes=[FLAWED_SOURCE],
            multi_agent=False,
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.attempts_used, 1)
        self.assertEqual(result.review_rounds, 0)
        self.assertEqual(result.review_verified_count, 0)
        self.assertEqual(result.review_findings, [])
        self.assertEqual(result.repair_state, {})
        self.assertEqual(result.traces[0].review_findings, [])
        self.assertFalse(orchestrator.multi_agent)
        self.assertIsNone(orchestrator.review_panel)
        self.assertEqual(adapter.poc_calls, ["com.example.security.FakeServiceSecurityTest"])
        self.assertEqual(len(llm.calls), 1)

    def test_review_parse_failure_is_recorded_without_blocking(self) -> None:
        orchestrator, _, _ = self._orchestrator(
            codes=[FLAWED_SOURCE],
            fixtures={"adversarial_poc": "not valid json at all"},
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.review_rounds, 1)
        self.assertEqual(result.review_verified_count, 0)
        self.assertEqual(len(result.review_agent_errors), 1)
        self.assertIn("adversarial_poc", result.review_agent_errors[0])
        self.assertIn("adversarial_poc", result.traces[0].review_agent_errors[0])

    def test_review_agent_tokens_are_added_to_attempt_cost_accounting(self) -> None:
        finding = ReviewFinding(
            finding_id="token-1",
            source_agent="security_semantic",
            file_path=SOURCE_FILE,
            line=8,
            summary="just a thought",
            verification_kind="none",
        )
        panel = ReviewPanel([TokenReviewAgent(REVIEWER_SPECS[0], finding=finding)])
        orchestrator, _, _ = self._orchestrator(
            codes=[FLAWED_SOURCE],
            review_panel=panel,
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.prompt_tokens, 150)
        self.assertEqual(result.completion_tokens, 70)
        self.assertGreater(result.cost_usd, 0)
        self.assertEqual(result.traces[0].prompt_tokens, 150)
        self.assertEqual(result.traces[0].completion_tokens, 70)

    def test_multi_agent_reviewer_parse_failure_output_is_isolated(self) -> None:
        panel = ReviewPanel([TokenReviewAgent(REVIEWER_SPECS[0], finding=None, parse_ok=False)])
        orchestrator, _, _ = self._orchestrator(
            codes=[FLAWED_SOURCE],
            review_panel=panel,
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.review_verified_count, 0)
        self.assertEqual(result.review_advisory_count, 0)
        self.assertEqual(result.review_agent_errors, ["security_semantic: bad json"])

    def test_mock_mode_selects_fixture_review_panel_and_custom_fixture_dirs(self) -> None:
        mock_dir = self.root / "mock"
        review_dir = self.root / "review_fixtures"
        orchestrator = VulnRepairOrchestrator(
            self._config(use_mock=True),
            dataset_path=self.dataset_path,
            baseline_dir=self.baseline_dir,
            use_templates=False,
            multi_agent=True,
            mock_fixtures_dir=mock_dir,
            review_fixtures_dir=review_dir,
            adapter=ScriptedAdapter(self.project_dir),
        )
        self.assertEqual(orchestrator.llm.fixtures_dir, mock_dir)
        self.assertIsNotNone(orchestrator.review_panel)
        assert orchestrator.review_panel is not None
        self.assertTrue(all(isinstance(agent, FixtureReviewAgent) for agent in orchestrator.review_panel.agents))
        self.assertEqual(len(orchestrator.review_panel.agents), 3)
        self.assertIsNotNone(orchestrator.finding_verifier)

    def test_false_positive_sample_never_invokes_review_panel(self) -> None:
        dataset = json.loads(self.dataset_path.read_text(encoding="utf-8"))
        dataset["samples"][0]["is_false_positive"] = True
        dataset["samples"][0]["sample_id"] = "FP-FAKE-01"
        self.dataset_path.write_text(json.dumps(dataset), encoding="utf-8")

        review_dir = self.root / "reviews_fp"
        fixture_path = review_dir / "FP-FAKE-01" / "security_semantic.json"
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        fixture_path.write_text(json.dumps(VALID_REVIEW_FIXTURE), encoding="utf-8")

        adapter = ScriptedAdapter(self.project_dir)
        llm = ScriptedRepairLLM(["NO_ACTION_NEEDED: input is already validated"])
        orchestrator = VulnRepairOrchestrator(
            self._config(),
            dataset_path=self.dataset_path,
            baseline_dir=self.baseline_dir,
            restore_after_run=False,
            use_templates=False,
            llm_client=llm,
            multi_agent=True,
            review_panel=build_fixture_review_panel(fixtures_dir=review_dir),
            adapter=adapter,
        )
        result = orchestrator.run()[0]

        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.final_stage, VulnStage.NO_ACTION_NEEDED)
        self.assertEqual(result.review_rounds, 0)
        self.assertEqual(result.review_findings, [])
        self.assertEqual(adapter.poc_calls, [])


if __name__ == "__main__":
    unittest.main()
