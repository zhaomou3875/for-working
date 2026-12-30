"""M3 Python 沙箱与内置/ Semgrep 规则单元测试。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.adapters.python_pytest import (
    DEFAULT_SEMGREP_PYTHON_RULES,
    PythonPytestAdapter,
)
from agent.adapters.python_sandbox import PythonPytestSandbox, parse_pytest_junit_failures
from agent.vuln.models import ScanFinding
from agent.vuln.python_security_scanner import PythonSecurityScanner

ROOT = Path(__file__).resolve().parents[1]
BASELINE_PY = ROOT / "agent" / "vuln" / "fixtures" / "baseline_python" / "app"
MOCK_PY = ROOT / "agent" / "vuln" / "fixtures" / "mock_python"
HARD_MOCK_PY = ROOT / "agent" / "vuln" / "fixtures" / "mock_hard_python"


class FakePythonSandbox:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.syntax_result = (True, [], "ok")

    def syntax_check(self) -> tuple:
        self.calls.append(("syntax_check",))
        return self.syntax_result

    def run_test(self, test_reference: str, target_reference: str, extra_args=None) -> tuple:
        self.calls.append(("run_test", test_reference, target_reference, extra_args))
        return True, [], None, "PASS"


class PythonPytestAdapterTests(unittest.TestCase):
    def test_detects_python_projects_and_rejects_unknown_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self.assertFalse(PythonPytestAdapter.detect(project))
            (project / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
            self.assertTrue(PythonPytestAdapter.detect(project))

        with self.assertRaises(ValueError):
            PythonPytestAdapter(project_dir=Path("."), sandbox=FakePythonSandbox(), rescan_engine="unknown")

    def test_delegates_pytest_gates_with_shared_return_shape(self) -> None:
        fake = FakePythonSandbox()
        adapter = PythonPytestAdapter(project_dir=Path("."), sandbox=fake)
        self.assertIs(adapter.sandbox(), fake)
        self.assertEqual(adapter.compile_or_syntax_check(), fake.syntax_result)
        self.assertEqual(adapter.run_tests("tests.test_business", "app.mod")[0], True)
        self.assertEqual(adapter.run_poc("tests.test_poc", "app.mod")[0], True)
        self.assertEqual(
            fake.calls,
            [
                ("syntax_check",),
                ("run_test", "tests.test_business", "app.mod", None),
                ("run_test", "tests.test_poc", "app.mod", []),
            ],
        )

    def test_poc_profile_paths_contract_and_normalization(self) -> None:
        profile = PythonPytestAdapter.poc_profile
        self.assertEqual(profile.framework, "pytest")
        self.assertEqual(profile.extra_args, ())
        path = profile.test_source_path(Path("app"), "tests.test_sql_review_test")
        self.assertEqual(path, Path("app") / "tests" / "test_sql_review_test.py")
        contract = "\n".join(profile.contract_lines("tests", "test_sql_generated_poc"))
        self.assertIn("Test module directory: `tests`", contract)
        self.assertIn("Test module filename: `test_sql_generated_poc.py`", contract)
        self.assertIn("dotted reference `tests.test_sql_generated_poc`", contract)
        self.assertIn("```python", contract)
        self.assertNotIn("@Tag", contract)

        adapter = PythonPytestAdapter(project_dir=Path("."), sandbox=FakePythonSandbox())
        self.assertEqual(
            adapter.test_source_path("tests.test_sql_review_test"),
            Path(".") / "tests" / "test_sql_review_test.py",
        )
        self.assertEqual(
            adapter.normalize_test_reference("tests/test_sql_review_test.py"),
            "tests.test_sql_review_test",
        )
        self.assertEqual(
            adapter.normalize_test_reference("tests.test_sql_review_test::test_case"),
            "tests.test_sql_review_test",
        )
        self.assertEqual(
            adapter.infer_test_reference("# test_fqcn: tests.test_inferred\n\ndef test_x():\n    pass\n"),
            "tests.test_inferred",
        )
        self.assertEqual(adapter.infer_test_reference("def test_x():\n    pass\n"), "")

    def test_extract_source_code_uses_raw_text_when_available(self) -> None:
        class Response:
            raw_text = "Here is the fix:\n```python\nfrom app.x import f\n\ndef f():\n    return {\"ok\": True}\n```\ntrailing"
            code = "{truncated"

        adapter = PythonPytestAdapter(project_dir=Path("."), sandbox=FakePythonSandbox())
        extracted = adapter.extract_source_code(Response())
        self.assertIn("def f():", extracted)
        self.assertIn('{"ok": True}', extracted)
        self.assertNotIn("trailing", extracted)

        class MockResponse:
            raw_text = ""
            code = "def f():\n    return 1\n"

        self.assertEqual(adapter.extract_source_code(MockResponse()), "def f():\n    return 1\n")

    def test_semgrep_engine_routes_and_filters(self) -> None:
        finding = ScanFinding("python.security.path-traversal", "CWE-22", 4, "path", "read_text")
        other = ScanFinding("python.security.sql-injection", "CWE-89", 2, "sql", "execute")
        proj = Path("target-python-app")
        with patch("agent.adapters.python_pytest.SemgrepScanner") as scanner_cls:
            scanner = scanner_cls.return_value
            scanner.scan_file.return_value = [other, finding]
            adapter = PythonPytestAdapter(
                project_dir=proj,
                sandbox=FakePythonSandbox(),
                rescan_engine="semgrep",
            )
            source = proj / "app" / "file_service.py"
            result = adapter.run_sast(source, "ignored", cwe="CWE-22")
            all_findings = adapter.run_sast(source, "ignored")

        scanner_cls.assert_called_once_with(
            project_dir=proj,
            config_path=DEFAULT_SEMGREP_PYTHON_RULES,
            semgrep_bin=None,
        )
        scanner.scan_file.assert_called_with(source)
        self.assertEqual(result, [finding])
        self.assertEqual(all_findings, [other, finding])


class PythonSandboxTests(unittest.TestCase):
    def _make_project(self, root: Path) -> PythonPytestSandbox:
        (root / "pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath = ['.']\n", encoding="utf-8")
        (root / "app").mkdir()
        (root / "app" / "__init__.py").write_text("", encoding="utf-8")
        (root / "app" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        return PythonPytestSandbox(root, timeout_seconds=30)

    def test_syntax_check_reports_python_syntax_error_and_passes_after_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sandbox = self._make_project(root)
            ok, errors, _ = sandbox.syntax_check()
            self.assertTrue(ok)
            self.assertEqual(errors, [])

            (root / "app" / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            ok, errors, raw = sandbox.syntax_check()
            self.assertFalse(ok)
            self.assertTrue(errors)
            self.assertEqual(errors[0].file_path.replace("\\", "/"), "app/broken.py")
            self.assertEqual(errors[0].line, 1)
            self.assertIn("invalid syntax", errors[0].message)
            self.assertIn("def broken(:", errors[0].code_snippet)
            self.assertIn("SYNTAX_ERROR", raw)

    def test_pytest_run_parses_passing_and_failing_tests_and_leaves_no_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sandbox = self._make_project(root)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_calc.py").write_text(
                "from app.calc import add\n\ndef test_add_ok():\n    assert add(1, 2) == 3\n",
                encoding="utf-8",
            )
            passed, failures, coverage, _ = sandbox.run_test("tests.test_calc", "app.calc")
            self.assertTrue(passed)
            self.assertEqual(failures, [])
            self.assertEqual(coverage.line_covered, 0)

            (tests_dir / "test_calc.py").write_text(
                "from app.calc import add\n\ndef test_add_bad():\n    assert add(1, 2) == 4\n",
                encoding="utf-8",
            )
            passed, failures, _, raw = sandbox.run_test("tests.test_calc", "app.calc")
            self.assertFalse(passed)
            self.assertEqual(len(failures), 1)
            self.assertEqual(failures[0].test_method, "test_add_bad")
            self.assertIn("assert", failures[0].message.lower())
            self.assertIn("FAILED", raw)
            self.assertFalse((root / ".pytest_cache").exists())
            self.assertFalse(list(root.rglob("*.pyc")))

    def test_parse_pytest_junit_failures_marks_collection_errors(self) -> None:
        xml = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest">
  <testcase classname="tests.test_x" name="test_ok" />
  <testcase classname="tests.test_x" name="test_fail"><failure message="assert 1 == 2">traceback</failure></testcase>
  <testcase classname="" name=""><error message="collection failure">ImportError while importing</error></testcase>
</testsuite></testsuites>
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "junit.xml"
            path.write_text(xml, encoding="utf-8")
            failures = parse_pytest_junit_failures(path)
        self.assertEqual(len(failures), 2)
        self.assertEqual(failures[0].failure_type, "Failure")
        self.assertEqual(failures[0].test_method, "test_fail")
        self.assertEqual(failures[1].failure_type, "CollectionError")
        self.assertIn("collection failure", failures[1].message)


class PythonSecurityScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = PythonSecurityScanner()

    def _cwes(self, path: Path) -> list[str]:
        return [finding.cwe for finding in self.scanner.scan_source(path.read_text(encoding="utf-8"))]

    def test_detects_vulnerable_python_baseline_samples(self) -> None:
        expectations = {
            "sql_service.py": "CWE-89",
            "command_service.py": "CWE-78",
            "file_service.py": "CWE-22",
            "report_service.py": "CWE-22",
            "order_repository.py": "CWE-89",
        }
        for name, cwe in expectations.items():
            with self.subTest(name=name):
                self.assertIn(cwe, self._cwes(BASELINE_PY / name))

    def test_negative_parameterized_and_fixed_fixtures_are_clean(self) -> None:
        self.assertNotIn("CWE-89", self._cwes(BASELINE_PY / "safe_lookup.py"))
        fixed_paths = [
            MOCK_PY / "SQLI-PY-01" / "attempt-2.py",
            MOCK_PY / "CMDI-PY-01" / "attempt-2.py",
            MOCK_PY / "PATH-PY-01" / "attempt-1.py",
            HARD_MOCK_PY / "PY-HARD-PATH-01" / "attempt-1.py",
            HARD_MOCK_PY / "PY-HARD-PATH-01" / "attempt-2.py",
            HARD_MOCK_PY / "PY-HARD-SQL-01" / "attempt-1.py",
            HARD_MOCK_PY / "PY-HARD-SQL-01" / "attempt-2.py",
        ]
        for path in fixed_paths:
            with self.subTest(path=path.name):
                self.assertEqual(self.scanner.scan_source(path.read_text(encoding="utf-8")), [])

    def test_flawed_first_attempt_sql_and_command_still_trip_scanner(self) -> None:
        self.assertIn("CWE-89", self._cwes(MOCK_PY / "SQLI-PY-01" / "attempt-1.py"))
        self.assertIn("CWE-78", self._cwes(MOCK_PY / "CMDI-PY-01" / "attempt-1.py"))

    def test_detects_format_and_percent_interpolation_rule_ids(self) -> None:
        source = (
            "def q(conn, user):\n"
            "    sql = \"SELECT * FROM users WHERE name = '{}'\".format(user)\n"
            "    sql2 = \"SELECT * FROM users WHERE name = '%s'\" % user\n"
            "    return conn.execute(sql), conn.execute(sql2)\n"
        )
        findings = self.scanner.scan_source(source)
        self.assertEqual({f.rule_id for f in findings}, {"python/security/sql-injection"})
        self.assertEqual([f.line for f in findings], [2, 3])


if __name__ == "__main__":
    unittest.main()
