"""M3 Python 端到端集成测试：真实 pytest 门禁、Mock 修复、多 Agent 审查与 PoC 生成。"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from agent.adapters import PythonPytestAdapter
from agent.config import AgentConfig
from agent.llm_client import LLMResponse
from agent.vuln.alert_parser import load_samples
from agent.vuln.models import VulnStage
from agent.vuln.orchestrator import (
    DEFAULT_PYTHON_DATASET_PATH,
    DEFAULT_PYTHON_MOCK_FIXTURES_DIR,
    DEFAULT_PYTHON_REVIEW_FIXTURES_DIR,
    VulnRepairOrchestrator,
)
from agent.vuln.poc_generator import PocGenerator

ROOT = Path(__file__).resolve().parents[1]
TARGET_PY = ROOT / "target-python-app"
HARD_DATASET = ROOT / "agent" / "vuln" / "data" / "m3_hard_cases.json"
HARD_MOCK = ROOT / "agent" / "vuln" / "fixtures" / "mock_hard_python"
HARD_REVIEWS = ROOT / "agent" / "vuln" / "fixtures" / "reviews_hard_python"


class PythonOrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project = self.root / "target-python-app"
        shutil.copytree(
            TARGET_PY,
            self.project,
            ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc"),
        )
        self.adapter = PythonPytestAdapter(self.project, timeout_seconds=30)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _config(self, max_retries: int = 3) -> AgentConfig:
        return AgentConfig(
            project_dir=self.project,
            output_dir=self.root / "reports",
            max_retries=max_retries,
            maven_timeout_seconds=30,
            use_mock=True,
        )

    def test_single_agent_sql_injection_retries_rescan_then_passes(self) -> None:
        orchestrator = VulnRepairOrchestrator(
            self._config(),
            adapter=self.adapter,
            restore_after_run=False,
            use_templates=True,
        )
        results = orchestrator.run(sample_filter="SQLI-PY-01")
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertTrue(result.pass_within_k)
        self.assertFalse(result.pass_at_1)
        self.assertEqual(result.attempts_used, 2)
        self.assertEqual(result.final_stage, VulnStage.PASSED)
        self.assertEqual(
            [trace.stage_reached for trace in result.traces],
            [VulnStage.RESCAN, VulnStage.PASSED],
        )
        self.assertTrue(result.traces[0].rescan_findings)
        fixed_source = (self.project / "app" / "sql_service.py").read_text(encoding="utf-8")
        self.assertIn("username = ?", fixed_source)
        self.assertIn("(username,)", fixed_source)

    def test_false_positive_python_sample_returns_no_action_needed(self) -> None:
        orchestrator = VulnRepairOrchestrator(
            self._config(max_retries=1),
            adapter=self.adapter,
            restore_after_run=False,
        )
        results = orchestrator.run(sample_filter="FP-SQL-PY-01")
        self.assertTrue(results[0].pass_within_k)
        self.assertEqual(results[0].final_stage, VulnStage.NO_ACTION_NEEDED)
        self.assertEqual(results[0].actual_action, "no_action_needed")

    def test_multi_agent_hard_case_verifies_python_reproduction_and_unifies_fix(self) -> None:
        orchestrator = VulnRepairOrchestrator(
            self._config(max_retries=3),
            dataset_path=HARD_DATASET,
            adapter=self.adapter,
            restore_after_run=False,
            multi_agent=True,
            mock_fixtures_dir=HARD_MOCK,
            review_fixtures_dir=HARD_REVIEWS,
        )
        results = orchestrator.run(sample_filter="PY-HARD-PATH-01")
        result = results[0]
        self.assertTrue(result.pass_within_k)
        self.assertFalse(result.pass_at_1)
        self.assertEqual(result.attempts_used, 2)
        self.assertEqual(result.review_rounds, 2)
        self.assertEqual(result.review_verified_count, 1)
        self.assertEqual(result.review_rejected_count, 1)
        self.assertEqual(
            [trace.stage_reached for trace in result.traces],
            [VulnStage.REVIEW_VERIFICATION, VulnStage.PASSED],
        )
        fixed_source = (self.project / "app" / "report_service.py").read_text(encoding="utf-8")
        self.assertIn("relative_to(base)", fixed_source)
        review_test = self.project / "tests" / "test_report_service_review_poc.py"
        self.assertFalse(review_test.exists())
        self.assertEqual(result.repair_state["round"], 2)
        self.assertEqual(result.repair_state["budget_left"], 1)
        self.assertEqual(
            set(result.repair_state["gate_results"]),
            {"compile", "business_regression", "rescan", "poc_verification"},
        )

    def test_python_multi_agent_advisory_does_not_block_acceptance(self) -> None:
        orchestrator = VulnRepairOrchestrator(
            self._config(max_retries=3),
            adapter=self.adapter,
            restore_after_run=False,
            multi_agent=True,
            mock_fixtures_dir=DEFAULT_PYTHON_MOCK_FIXTURES_DIR,
            review_fixtures_dir=DEFAULT_PYTHON_REVIEW_FIXTURES_DIR,
        )
        results = orchestrator.run(sample_filter="SQLI-PY-01")
        result = results[0]
        self.assertTrue(result.pass_within_k)
        self.assertEqual(result.review_rounds, 1)
        self.assertEqual(result.review_verified_count, 0)
        self.assertEqual(result.review_advisory_count, 1)
        self.assertEqual(result.final_stage, VulnStage.PASSED)


class PythonPocGeneratorTests(unittest.TestCase):
    def test_generates_python_poc_that_fails_on_vulnerable_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "target-python-app"
            shutil.copytree(
                TARGET_PY,
                project,
                ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc"),
            )
            sample = load_samples(
                dataset_path=DEFAULT_PYTHON_DATASET_PATH,
                project_dir=project,
                sample_filter="SQLI-PY-01",
            )[0]
            adapter = PythonPytestAdapter(project, timeout_seconds=30)
            code = """import sqlite3

from app.sql_service import find_user


def test_sql_injection_is_blocked():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice', 'admin')")
    assert find_user(conn, "' OR '1'='1") is None
"""

            class FakeLLM:
                def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
                    return LLMResponse(code=code, prompt_tokens=10, completion_tokens=10)

            source = (project / "app" / "sql_service.py").read_text(encoding="utf-8")
            generator = PocGenerator(
                project_dir=project,
                sandbox=None,
                llm_client=FakeLLM(),
                max_attempts=1,
                adapter=adapter,
            )
            result = generator.generate(sample, sample.alert, None, source)
            self.assertIsNotNone(result)
            assert result is not None
            self.assertTrue(result.valid_on_vulnerable)
            self.assertEqual(result.test_fqcn, "tests.test_sqli_py_01_generated_poc")
            self.assertTrue((project / "tests" / "test_sqli_py_01_generated_poc.py").exists())


if __name__ == "__main__":
    unittest.main()
