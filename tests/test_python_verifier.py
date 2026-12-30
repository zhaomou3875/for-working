"""M3 确定性 Verifier 的 Python 复现测试执行、清理与 SAST 复核测试。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.adapters import PythonPytestAdapter
from agent.multi_agent.verifier import FindingVerifier
from agent.vuln.alert_parser import load_samples
from agent.vuln.state import FindingStatus, ReviewFinding

ROOT = Path(__file__).resolve().parents[1]
HARD_DATASET = ROOT / "agent" / "vuln" / "data" / "m3_hard_cases.json"
HIDDEN_TESTS = ROOT / "agent" / "vuln" / "fixtures" / "hidden_tests_python"
MOCK_HARD = ROOT / "agent" / "vuln" / "fixtures" / "mock_hard_python"

REPORT_REVIEW_CODE = (HIDDEN_TESTS / "test_report_service_review_poc.py").read_text(encoding="utf-8")


class PythonFindingVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        (self.project / "pyproject.toml").write_text(
            "[tool.pytest.ini_options]\npythonpath = ['.']\n", encoding="utf-8"
        )
        (self.project / "app").mkdir()
        (self.project / "app" / "__init__.py").write_text("", encoding="utf-8")
        self.source_path = self.project / "app" / "report_service.py"
        self.flawed_source = (MOCK_HARD / "PY-HARD-PATH-01" / "attempt-1.py").read_text(encoding="utf-8")
        self.fixed_source = (MOCK_HARD / "PY-HARD-PATH-01" / "attempt-2.py").read_text(encoding="utf-8")
        self.source_path.write_text(self.flawed_source, encoding="utf-8")
        self.sample = load_samples(
            dataset_path=HARD_DATASET,
            project_dir=ROOT / "target-python-app",
            sample_filter="PY-HARD-PATH-01",
        )[0]
        self.adapter = PythonPytestAdapter(self.project, timeout_seconds=30)
        self.verifier = FindingVerifier(self.adapter)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _finding(self, **overrides) -> ReviewFinding:
        defaults = {
            "finding_id": "py-f1",
            "source_agent": "security_semantic",
            "file_path": "app/report_service.py",
            "line": 11,
            "summary": "absolute path bypasses substring check",
            "verification_kind": "security_test",
            "verification_test_code": REPORT_REVIEW_CODE,
            "verification_test_fqcn": "tests.test_report_service_review_poc",
        }
        defaults.update(overrides)
        return ReviewFinding(**defaults)

    def _review_path(self, ref: str = "tests.test_report_service_review_poc") -> Path:
        return self.project / "tests" / f"{ref.split('.')[-1]}.py"

    def test_failing_pytest_reproduction_is_verified_normalized_and_cleaned(self) -> None:
        verdict = self.verifier.verify(
            self._finding(verification_test_fqcn="tests/test_report_service_review_poc.py"),
            self.sample,
            self.flawed_source,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.VERIFIED)
        self.assertEqual(verdict.verification_test_fqcn, "tests.test_report_service_review_poc")
        self.assertIn("failed on candidate patch", verdict.verdict_reason)
        self.assertIn("test_blocks_absolute_path_outside_base_dir", verdict.verdict_reason)
        self.assertFalse(self._review_path().exists())

    def test_passing_pytest_reproduction_is_rejected_and_cleaned(self) -> None:
        code = "def test_ok():\n    assert True\n"
        verdict = self.verifier.verify(
            self._finding(
                verification_test_fqcn="tests.test_passing_review",
                verification_test_code=code,
            ),
            self.sample,
            self.flawed_source,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("passed on the candidate patch", verdict.verdict_reason)
        self.assertFalse(self._review_path("tests.test_passing_review").exists())

    def test_syntax_error_reproduction_is_rejected_before_pytest(self) -> None:
        verdict = self.verifier.verify(
            self._finding(
                verification_test_fqcn="tests.test_broken_review",
                verification_test_code="def broken(:\n    pass\n",
            ),
            self.sample,
            self.flawed_source,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("did not compile", verdict.verdict_reason)
        self.assertFalse(self._review_path("tests.test_broken_review").exists())

    def test_collection_error_is_rejected_instead_of_counted_as_verified(self) -> None:
        code = "import definitely_missing_module_xyz\n\ndef test_never_runs():\n    assert True\n"
        verdict = self.verifier.verify(
            self._finding(
                verification_test_fqcn="tests.test_collection_error",
                verification_test_code=code,
            ),
            self.sample,
            self.flawed_source,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("failed to collect or import", verdict.verdict_reason)
        self.assertFalse(self._review_path("tests.test_collection_error").exists())

    def test_invalid_or_traversal_python_references_are_rejected_without_writes(self) -> None:
        for bad_ref in ["../../Outside", "tests/../evil.py", "/abs/test.py", "com..example.Bad"]:
            with self.subTest(bad_ref=bad_ref):
                verdict = self.verifier.verify(
                    self._finding(verification_test_fqcn=bad_ref),
                    self.sample,
                    self.flawed_source,
                    self.source_path,
                )
                self.assertEqual(verdict.status, FindingStatus.REJECTED)
                self.assertIn("Invalid verification test FQCN", verdict.verdict_reason)
        self.assertFalse((self.project.parent / "Outside.py").exists())
        self.assertFalse((self.project / "evil.py").exists())

    def test_reference_can_be_inferred_from_comment_convention(self) -> None:
        code = "# test_fqcn: tests.test_inferred_review\n\ndef test_ok():\n    assert True\n"
        verdict = self.verifier.verify(
            self._finding(verification_test_fqcn="", verification_test_code=code),
            self.sample,
            self.flawed_source,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("passed on the candidate patch", verdict.verdict_reason)
        self.assertFalse(self._review_path("tests.test_inferred_review").exists())

    def test_sast_rule_verification_reproduces_on_vulnerable_and_rejects_fixed(self) -> None:
        base_finding = self._finding(
            verification_kind="sast_rule",
            verification_test_code="",
            verification_test_fqcn="",
            verification_cwe="CWE-22",
        )
        vulnerable_source = (ROOT / "agent" / "vuln" / "fixtures" / "baseline_python" / "app" / "report_service.py").read_text(encoding="utf-8")
        reproduced = self.verifier.verify(base_finding, self.sample, vulnerable_source, self.source_path)
        self.assertEqual(reproduced.status, FindingStatus.VERIFIED)
        self.assertIn("SAST rescan reproduced", reproduced.verdict_reason)

        cleared = self.verifier.verify(base_finding, self.sample, self.fixed_source, self.source_path)
        self.assertEqual(cleared.status, FindingStatus.REJECTED)
        self.assertIn("did not reproduce", cleared.verdict_reason)


if __name__ == "__main__":
    unittest.main()
