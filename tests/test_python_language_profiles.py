"""M3 语言无关 Prompt 与 Python 补丁护栏测试。"""

from __future__ import annotations

import unittest
from pathlib import Path

from agent.adapters import (
    JAVA_LANGUAGE_PROFILE,
    PYTHON_LANGUAGE_PROFILE,
    PythonPytestAdapter,
)
from agent.multi_agent.models import ReviewRequest
from agent.multi_agent.prompts import build_review_fix_prompt, build_review_prompt
from agent.multi_agent.reviewers import REVIEWER_SPECS
from agent.vuln.alert_parser import load_samples
from agent.vuln.patch_guard import check_python_patch
from agent.vuln.prompts import VULN_SYSTEM_PROMPT, build_initial_prompt, build_repair_prompt
from agent.vuln.rule_templates import DEFAULT_PYTHON_TEMPLATES_PATH, load_templates, retrieve_template
from agent.vuln.state import ReviewFinding

ROOT = Path(__file__).resolve().parents[1]


class LanguagePromptProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.python_sample = load_samples(
            dataset_path=ROOT / "agent" / "vuln" / "data" / "owasp_python_samples.json",
            project_dir=ROOT / "target-python-app",
            sample_filter="SQLI-PY-01",
        )[0]
        self.java_sample = load_samples(
            project_dir=ROOT / "target-java-app",
            sample_filter="SQLI-01",
        )[0]

    def test_java_prompt_keeps_java_profile_and_default_system_prompt(self) -> None:
        self.assertEqual(VULN_SYSTEM_PROMPT, JAVA_LANGUAGE_PROFILE.repair_system_prompt)
        self.assertIs(PythonPytestAdapter.profile, PYTHON_LANGUAGE_PROFILE)
        prompt = build_initial_prompt(
            self.java_sample,
            self.java_sample.alert,
            None,
            "class SqlInjectionService {}",
        )
        self.assertIn("```java", prompt)
        self.assertIn("return the complete repaired Java file", prompt)

    def test_initial_and_repair_prompts_use_python_fences_and_label(self) -> None:
        template = retrieve_template(load_templates(DEFAULT_PYTHON_TEMPLATES_PATH), "CWE-89")
        self.assertIsNotNone(template)
        initial = build_initial_prompt(
            self.python_sample,
            self.python_sample.alert,
            template,
            "def find_user(conn, username):\n    return None\n",
            business_test_code="def test_business():\n    assert True\n",
            security_test_code="def test_security():\n    assert True\n",
            language_profile=PYTHON_LANGUAGE_PROFILE,
        )
        self.assertIn("```python", initial)
        self.assertNotIn("```java", initial)
        self.assertIn("return the complete repaired Python file", initial)
        self.assertIn("sqlite3.Connection.execute", initial)

        repair = build_repair_prompt(
            self.python_sample,
            self.python_sample.alert,
            template,
            "def find_user(conn, username):\n    return None\n",
            "def find_user(conn, username):\n    return conn\n",
            "SAST rescan still reports the vulnerability",
            2,
            business_test_code="def test_business():\n    assert True\n",
            security_test_code="def test_security():\n    assert True\n",
            language_profile=PYTHON_LANGUAGE_PROFILE,
        )
        self.assertIn("```python", repair)
        self.assertNotIn("```java", repair)
        self.assertIn("Return the complete corrected Python source file", repair)

    def test_review_prompts_use_request_language_profile(self) -> None:
        spec = REVIEWER_SPECS[0]
        python_request = ReviewRequest(
            sample=self.python_sample,
            alert=self.python_sample.alert,
            template=retrieve_template(load_templates(DEFAULT_PYTHON_TEMPLATES_PATH), "CWE-89"),
            original_source="def find_user(conn, username):\n    return None\n",
            candidate_source="def find_user(conn, username):\n    return None\n",
            candidate_diff="",
            language_profile=PYTHON_LANGUAGE_PROFILE,
        )
        python_prompt = build_review_prompt(python_request, spec)
        self.assertIn("```python", python_prompt)
        self.assertIn("tests.test_sql_review_test", python_prompt)
        self.assertIn("pytest", python_prompt)
        self.assertNotIn("JUnit 5", python_prompt)
        self.assertNotIn("src/main/java", python_prompt)

        java_request = ReviewRequest(
            sample=self.java_sample,
            alert=self.java_sample.alert,
            template=None,
            original_source="class SqlInjectionService {}",
            candidate_source="class SqlInjectionService {}",
            candidate_diff="",
        )
        java_prompt = build_review_prompt(java_request, spec)
        self.assertIn("```java", java_prompt)
        self.assertIn("com.example.security.UniqueReviewTest", java_prompt)
        self.assertIn("JUnit 5", java_prompt)

    def test_unified_fix_prompt_uses_python_contract_and_template(self) -> None:
        issue = ReviewFinding(
            finding_id="f1",
            source_agent="security_semantic",
            file_path="app/report_service.py",
            line=11,
            summary="absolute path bypasses substring check",
            severity="high",
            evidence="only checks ..",
            reproduction="absolute path",
            suggested_fix="use relative_to",
            status="verified",
            verification_kind="security_test",
            verification_test_fqcn="tests.test_report_service_review_poc",
            verdict_reason="reproduction test failed on candidate patch",
        )
        prompt = build_review_fix_prompt(
            self.python_sample,
            self.python_sample.alert,
            None,
            "def find_user(conn, username):\n    return None\n",
            "def find_user(conn, username):\n    return conn\n",
            [issue],
            language_profile=PYTHON_LANGUAGE_PROFILE,
        )
        self.assertIn("```python", prompt)
        self.assertNotIn("```java", prompt)
        self.assertIn("preserving all public function signatures", prompt)
        self.assertIn("complete corrected Python source file", prompt)


class PythonPatchGuardTests(unittest.TestCase):
    ORIGINAL = (
        "from pathlib import Path\n\n"
        "def load_report(report_dir: str, name: str) -> str:\n"
        "    base = Path(report_dir)\n"
        "    target = base / name\n"
        "    return target.read_text(encoding='utf-8')\n"
    )

    def test_accepts_function_preserving_safe_fix(self) -> None:
        patched = (
            "from pathlib import Path\n\n"
            "def load_report(report_dir: str, name: str) -> str:\n"
            "    base = Path(report_dir).resolve()\n"
            "    target = (base / name).resolve()\n"
            "    try:\n"
            "        target.relative_to(base)\n"
            "    except ValueError as exc:\n"
            "        raise ValueError('escapes') from exc\n"
            "    return target.read_text(encoding='utf-8')\n"
        )
        self.assertEqual(check_python_patch(self.ORIGINAL, patched), [])

    def test_rejects_empty_identical_removed_and_shrunk_patches(self) -> None:
        self.assertTrue(check_python_patch(self.ORIGINAL, "   "))
        self.assertTrue(any("identical" in item for item in check_python_patch(self.ORIGINAL, self.ORIGINAL)))
        removed = "from pathlib import Path\n\ndef other_report(report_dir, name):\n    return ''\n"
        self.assertTrue(any("removed" in item and "load_report" in item for item in check_python_patch(self.ORIGINAL, removed)))
        shrunk = "def load_report(report_dir: str, name: str) -> str: return ''\n"
        self.assertTrue(any("shrank" in item for item in check_python_patch(self.ORIGINAL, shrunk)))

    def test_rejects_renamed_python_class(self) -> None:
        original = "class ReportService:\n    def load(self):\n        return 'x'\n"
        patched = "class OtherService:\n    def load(self):\n        return 'x'\n"
        issues = check_python_patch(original, patched)
        self.assertTrue(any("Class declaration changed" in item for item in issues))


if __name__ == "__main__":
    unittest.main()
