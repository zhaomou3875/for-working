"""M2 确定性 Verifier 单元测试：只认编译/测试/SAST 的执行证据，并清理验证测试。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.adapters.base import LanguageAdapter, PocProfile
from agent.adapters.java_maven import JAVA_POC_PROFILE
from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail
from agent.multi_agent.verifier import FindingVerifier
from agent.vuln.alert_parser import load_samples
from agent.vuln.models import ScanFinding
from agent.vuln.state import FindingStatus, ReviewFinding


class FakeAdapter(LanguageAdapter):
    language = "fake"
    poc_profile = PocProfile(
        language_label="Fake",
        framework="FakeTest",
        file_extension=".java",
        test_root="tests",
        code_fence="java",
        tag_annotation="@Tag",
    )

    def __init__(
        self,
        project_dir: Path,
        *,
        sast_findings: list[ScanFinding] | None = None,
        sast_error: Exception | None = None,
        compile_outcome: tuple | None = None,
        run_results: list[tuple] | None = None,
    ) -> None:
        self.project_dir = project_dir
        self.sast_findings = list(sast_findings or [])
        self.sast_error = sast_error
        self.compile_outcome = compile_outcome or (True, [], "compile ok")
        self.run_results = list(run_results or [])
        self.poc_calls: list[str] = []
        self.test_existed_at_call: list[bool] = []

    @classmethod
    def detect(cls, project_dir: Path) -> bool:
        return True

    def compile_or_syntax_check(self) -> tuple:
        return self.compile_outcome

    def run_tests(self, test_fqcn: str, target_fqcn: str) -> tuple:
        return True, [], CoverageStats(), "pass"

    def run_sast(
        self,
        source_path: Path,
        source_code: str,
        *,
        cwe: str | None = None,
        rule_id: str | None = None,
    ) -> list[ScanFinding]:
        if self.sast_error is not None:
            raise self.sast_error
        return list(self.sast_findings)

    def run_poc(self, test_fqcn: str, target_fqcn: str) -> tuple:
        self.poc_calls.append(test_fqcn)
        self.test_existed_at_call.append(self.test_source_path(test_fqcn).exists())
        if self.run_results:
            return self.run_results.pop(0)
        return True, [], CoverageStats(), "PASS"

    def sandbox(self):
        return None


def _failed(message: str = "expected SecurityException but nothing was thrown") -> tuple:
    return (
        False,
        [TestFailureDetail("ReviewTest", "attack", "AssertionError", message, "trace")],
        CoverageStats(),
        "FAIL",
    )


def _passed() -> tuple:
    return True, [], CoverageStats(), "PASS"


TEST_CODE = """package com.example.security;

import org.junit.jupiter.api.Test;

class SqlReviewTest {
    @Test
    void blocksAttack() {
    }
}
"""


def _finding(**overrides) -> ReviewFinding:
    defaults = {
        "finding_id": "f1",
        "source_agent": "security_semantic",
        "file_path": "src/main/java/com/example/security/SqlInjectionService.java",
        "line": 12,
        "summary": "payload still bypasses",
        "verification_kind": "security_test",
        "verification_test_code": TEST_CODE,
    }
    defaults.update(overrides)
    return ReviewFinding(**defaults)


class FindingVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = load_samples(
            project_dir=Path(__file__).resolve().parents[1] / "target-java-app",
            sample_filter="SQLI-01",
        )[0]
        self.tmp = tempfile.TemporaryDirectory()
        self.project_dir = Path(self.tmp.name)
        self.source_path = self.project_dir / self.sample.source_file
        self.source_path.parent.mkdir(parents=True, exist_ok=True)
        self.source_path.write_text("public class SqlInjectionService {}\n", encoding="utf-8")
        self.candidate = "public class SqlInjectionService { /* candidate */ }\n"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _verifier(self, adapter: FakeAdapter) -> FindingVerifier:
        return FindingVerifier(adapter)

    def test_failing_reproduction_test_on_candidate_is_verified_and_cleaned_up(self) -> None:
        adapter = FakeAdapter(self.project_dir, run_results=[_failed("OR 1=1 bypass")])
        verifier = self._verifier(adapter)

        verdict = verifier.verify(_finding(), self.sample, self.candidate, self.source_path)

        self.assertEqual(verdict.status, FindingStatus.VERIFIED)
        self.assertEqual(verdict.verification_test_fqcn, "com.example.security.SqlReviewTest")
        self.assertIn("OR 1=1 bypass", verdict.verdict_reason)
        self.assertEqual(adapter.poc_calls, ["com.example.security.SqlReviewTest"])
        self.assertEqual(adapter.test_existed_at_call, [True])
        self.assertFalse(adapter.test_source_path("com.example.security.SqlReviewTest").exists())

    def test_passing_reproduction_test_on_candidate_is_rejected(self) -> None:
        adapter = FakeAdapter(self.project_dir, run_results=[_passed()])
        verdict = self._verifier(adapter).verify(_finding(), self.sample, self.candidate, self.source_path)

        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("passed on the candidate patch", verdict.verdict_reason)
        self.assertFalse(adapter.test_source_path("com.example.security.SqlReviewTest").exists())

    def test_compile_failure_rejects_without_running_test(self) -> None:
        adapter = FakeAdapter(
            self.project_dir,
            compile_outcome=(False, [CompileErrorDetail("SqlReviewTest.java", 3, 1, "cannot find symbol", "x")], "boom"),
        )
        verdict = self._verifier(adapter).verify(_finding(), self.sample, self.candidate, self.source_path)

        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("did not compile", verdict.verdict_reason)
        self.assertIn("cannot find symbol", verdict.verdict_reason)
        self.assertEqual(adapter.poc_calls, [])
        self.assertFalse(adapter.test_source_path("com.example.security.SqlReviewTest").exists())

    def test_existing_test_path_is_never_overwritten(self) -> None:
        existing = self.project_dir / "tests" / "com" / "example" / "security" / "SqlReviewTest.java"
        existing.parent.mkdir(parents=True, exist_ok=True)
        existing.write_text("// existing test", encoding="utf-8")
        adapter = FakeAdapter(self.project_dir)

        verdict = self._verifier(adapter).verify(_finding(), self.sample, self.candidate, self.source_path)

        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("already exists", verdict.verdict_reason)
        self.assertEqual(existing.read_text(encoding="utf-8"), "// existing test")
        self.assertEqual(adapter.poc_calls, [])

    def test_missing_test_code_stays_advisory(self) -> None:
        adapter = FakeAdapter(self.project_dir)
        verdict = self._verifier(adapter).verify(
            _finding(verification_test_code=""), self.sample, self.candidate, self.source_path
        )
        self.assertEqual(verdict.status, FindingStatus.ADVISORY)
        self.assertIn("no test_code", verdict.verdict_reason)

    def test_uninferable_fqcn_stays_advisory(self) -> None:
        adapter = FakeAdapter(self.project_dir)
        verdict = self._verifier(adapter).verify(
            _finding(verification_test_code="void notEvenAJavaFile() {}"),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.ADVISORY)
        self.assertIn("Could not infer", verdict.verdict_reason)

    def test_invalid_or_traversal_fqcn_is_rejected_before_writing_files(self) -> None:
        adapter = FakeAdapter(self.project_dir)
        for bad_fqcn in ["../../Outside", "com.example.security.Slash/Name", "com..example.Bad", "1Bad.Name"]:
            verdict = self._verifier(adapter).verify(
                _finding(verification_test_fqcn=bad_fqcn), self.sample, self.candidate, self.source_path
            )
            self.assertEqual(verdict.status, FindingStatus.REJECTED, bad_fqcn)
            self.assertIn("Invalid verification test FQCN", verdict.verdict_reason)
        self.assertEqual(adapter.poc_calls, [])
        self.assertFalse((self.project_dir / "Outside.java").exists())

    def test_explicit_test_fqcn_is_used(self) -> None:
        adapter = FakeAdapter(self.project_dir, run_results=[_failed()])
        verdict = self._verifier(adapter).verify(
            _finding(
                verification_test_fqcn="com.example.security.CustomReviewTest",
                verification_test_code="class Whatever {}",
            ),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.VERIFIED)
        self.assertEqual(adapter.poc_calls, ["com.example.security.CustomReviewTest"])

    def test_run_without_failures_is_rejected(self) -> None:
        adapter = FakeAdapter(
            self.project_dir,
            run_results=[(False, [], CoverageStats(), "No tests were executed")],
        )
        verdict = self._verifier(adapter).verify(_finding(), self.sample, self.candidate, self.source_path)
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("did not execute", verdict.verdict_reason)

    def test_none_kind_stays_advisory(self) -> None:
        adapter = FakeAdapter(self.project_dir)
        verdict = self._verifier(adapter).verify(
            _finding(verification_kind="none", verification_test_code=""),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.ADVISORY)
        self.assertIn("advisory", verdict.verdict_reason)

    def test_sast_rule_reproduced_is_verified(self) -> None:
        finding = ScanFinding("java.security.sql-injection", "CWE-89", 14, "SQL injection", "stmt.execute(sql)")
        adapter = FakeAdapter(self.project_dir, sast_findings=[finding])
        verdict = self._verifier(adapter).verify(
            _finding(verification_kind="sast_rule", verification_test_code="", verification_rule_id="java.security.sql-injection"),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.VERIFIED)
        self.assertIn("SAST rescan reproduced", verdict.verdict_reason)

    def test_sast_rule_not_reproduced_is_rejected(self) -> None:
        adapter = FakeAdapter(self.project_dir, sast_findings=[])
        verdict = self._verifier(adapter).verify(
            _finding(verification_kind="sast_rule", verification_test_code=""),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("did not reproduce", verdict.verdict_reason)

    def test_sast_exception_is_rejected(self) -> None:
        adapter = FakeAdapter(self.project_dir, sast_error=RuntimeError("semgrep missing"))
        verdict = self._verifier(adapter).verify(
            _finding(verification_kind="sast_rule", verification_test_code=""),
            self.sample,
            self.candidate,
            self.source_path,
        )
        self.assertEqual(verdict.status, FindingStatus.REJECTED)
        self.assertIn("semgrep missing", verdict.verdict_reason)

    def test_java_poc_profile_test_path_matches_maven_layout(self) -> None:
        path = JAVA_POC_PROFILE.test_source_path(
            self.project_dir, "com.example.security.ReviewPocTest"
        )
        self.assertEqual(
            path,
            self.project_dir / "src" / "test" / "java" / "com" / "example" / "security" / "ReviewPocTest.java",
        )


if __name__ == "__main__":
    unittest.main()
