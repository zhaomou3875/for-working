"""语言适配器 M1 单元测试：接口边界、Java 原样封装、PoC 配置收敛。"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.adapters import JAVA_POC_PROFILE, JavaMavenAdapter, LanguageAdapter, PocProfile
from agent.adapters.java_maven import JAVA_POC_SYSTEM_PROMPT
from agent.llm_client import LLMResponse
from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail
from agent.vuln.alert_parser import load_samples
from agent.vuln.models import ScanFinding
from agent.vuln.poc_generator import PocGenerator


class FakeSandbox:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.compile_result = (True, [], "compiled")
        self.test_result = (
            False,
            [TestFailureDetail("TestClass", "testMethod", "AssertionError", "failed")],
            CoverageStats(line_covered=3, line_missed=1),
            "test output",
        )

    def test_compile(self) -> tuple:
        self.calls.append(("test_compile",))
        return self.compile_result

    def run_test_class(self, test_fqcn: str, target_fqcn: str, extra_args=None) -> tuple:
        self.calls.append(("run_test_class", test_fqcn, target_fqcn, extra_args))
        return self.test_result


class LanguageAdapterContractTests(unittest.TestCase):
    def test_language_adapter_exposes_six_core_abstract_methods(self) -> None:
        self.assertEqual(
            LanguageAdapter.__abstractmethods__,
            frozenset(
                {
                    "detect",
                    "compile_or_syntax_check",
                    "run_tests",
                    "run_sast",
                    "run_poc",
                    "sandbox",
                }
            ),
        )

    def test_java_adapter_detects_maven_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            self.assertFalse(JavaMavenAdapter.detect(project))
            (project / "pom.xml").write_text("<project/>", encoding="utf-8")
            self.assertTrue(JavaMavenAdapter.detect(project))


class JavaMavenAdapterTests(unittest.TestCase):
    def _adapter(self, sandbox: FakeSandbox | None = None, **kwargs) -> tuple[JavaMavenAdapter, FakeSandbox]:
        fake = sandbox or FakeSandbox()
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            adapter = JavaMavenAdapter(project_dir=project, sandbox=fake, **kwargs)
        return adapter, fake

    def test_delegates_existing_gates_with_identical_return_structures(self) -> None:
        adapter, fake = self._adapter()
        self.assertIs(adapter.sandbox(), fake)

        self.assertEqual(adapter.compile_or_syntax_check(), fake.compile_result)
        self.assertEqual(
            adapter.run_tests("com.example.security.SqlInjectionServiceBusinessTest", "com.example.security.SqlInjectionService"),
            fake.test_result,
        )
        self.assertEqual(
            adapter.run_poc("com.example.security.SqlInjectionServiceSecurityTest", "com.example.security.SqlInjectionService"),
            fake.test_result,
        )
        self.assertEqual(fake.calls[0], ("test_compile",))
        self.assertEqual(
            fake.calls[1],
            (
                "run_test_class",
                "com.example.security.SqlInjectionServiceBusinessTest",
                "com.example.security.SqlInjectionService",
                None,
            ),
        )
        self.assertEqual(
            fake.calls[2],
            (
                "run_test_class",
                "com.example.security.SqlInjectionServiceSecurityTest",
                "com.example.security.SqlInjectionService",
                ["-Dsurefire.excluded.groups=none"],
            ),
        )

    def test_builtin_sast_rescan_supports_target_cwe_and_rule_filtering(self) -> None:
        adapter, _ = self._adapter()
        source = (
            "class Demo {\n"
            "  void q(String username) {\n"
            "    String sql = \"SELECT * FROM users WHERE name = '\" + username + \"'\";\n"
            "  }\n"
            "}\n"
        )
        all_findings = adapter.run_sast(Path("Demo.java"), source)
        self.assertTrue(all_findings)
        self.assertTrue(all(f.cwe == "CWE-89" for f in all_findings))
        self.assertEqual(adapter.run_sast(Path("Demo.java"), source, cwe="CWE-89"), all_findings)
        self.assertEqual(adapter.run_sast(Path("Demo.java"), source, cwe="CWE-22"), [])
        self.assertEqual(
            adapter.run_sast(Path("Demo.java"), source, rule_id="java/security/sql-injection"),
            all_findings,
        )

    def test_semgrep_engine_routes_through_semgrep_scanner_and_filters(self) -> None:
        finding = ScanFinding(rule_id="java/security/sql-injection", cwe="CWE-89", line=2, message="sql")
        other = ScanFinding(rule_id="java/security/other", cwe="CWE-22", line=5, message="other")
        with patch("agent.adapters.java_maven.SemgrepScanner") as scanner_cls:
            scanner = scanner_cls.return_value
            scanner.scan_file.return_value = [other, finding]
            fake = FakeSandbox()
            adapter = JavaMavenAdapter(project_dir=Path("."), sandbox=fake, rescan_engine="semgrep")
            source = Path("Demo.java")
            result = adapter.run_sast(source, "ignored", cwe="CWE-89")

        scanner_cls.assert_called_once()
        scanner.scan_file.assert_called_once_with(source)
        self.assertEqual(result, [finding])
        self.assertEqual(adapter.run_sast(source, "ignored"), [other, finding])

    def test_rejects_unknown_rescan_engine(self) -> None:
        with self.assertRaises(ValueError):
            JavaMavenAdapter(project_dir=Path("."), sandbox=FakeSandbox(), rescan_engine="unknown")

    def test_poc_profile_owns_java_test_layout_and_framework_metadata(self) -> None:
        fqcn = "com.example.security.SQLI_01GeneratedPocTest"
        expected = Path("src/test/java/com/example/security/SQLI_01GeneratedPocTest.java")
        self.assertEqual(JAVA_POC_PROFILE.test_source_path(Path("app"), fqcn), Path("app") / expected)
        self.assertEqual(JAVA_POC_PROFILE.framework, "JUnit 5")
        self.assertEqual(JAVA_POC_PROFILE.extra_args, ("-Dsurefire.excluded.groups=none",))
        self.assertEqual(JAVA_POC_PROFILE.system_prompt, JAVA_POC_SYSTEM_PROMPT)
        contract = "\n".join(JAVA_POC_PROFILE.contract_lines("com.example.security", "SQLI_01GeneratedPocTest"))
        self.assertIn('@Tag("security-poc")', contract)
        self.assertIn("Java test file in one ```java block", contract)

        adapter, _ = self._adapter()
        self.assertEqual(adapter.test_source_path(fqcn), adapter.project_dir / expected)


class PocGeneratorProfileTests(unittest.TestCase):
    def test_generator_uses_injected_profile_for_path_args_and_prompts(self) -> None:
        code = "package com.example.security;\nclass SQLI_01GeneratedPocTest {}\n"

        class RecordingLLM:
            def __init__(self) -> None:
                self.system_prompts: list[str] = []

            def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
                self.system_prompts.append(system_prompt)
                return LLMResponse(code=code, prompt_tokens=1, completion_tokens=1)

        sample = load_samples(
            project_dir=Path(__file__).resolve().parents[1] / "target-java-app",
            sample_filter="SQLI-01",
        )[0]
        profile = PocProfile(
            language_label="Java",
            framework="JUnit 5",
            file_extension=".java",
            test_root="src/custom-tests",
            code_fence="java",
            tag_annotation='@Tag("security-poc")',
            extra_args=("-Dcustom.flag=true",),
            system_prompt="CUSTOM POC SYSTEM PROMPT",
            blocked_assertion_example="expect a SecurityException",
        )
        fake = FakeSandbox()
        fake.compile_result = (True, [], "ok")
        fake.test_result = (
            False,
            [TestFailureDetail("SQLI_01GeneratedPocTest", "attack", "AssertionError", "attack succeeded")],
            CoverageStats(),
            "failed",
        )
        llm = RecordingLLM()
        with tempfile.TemporaryDirectory() as tmp:
            generator = PocGenerator(
                project_dir=Path(tmp),
                sandbox=fake,
                llm_client=llm,
                max_attempts=1,
                poc_profile=profile,
            )
            result = generator.generate(sample, sample.alert, None, "class SqlInjectionService {}")

            expected_path = (
                Path(tmp)
                / "src"
                / "custom-tests"
                / "com"
                / "example"
                / "security"
                / "SQLI_01GeneratedPocTest.java"
            )
            self.assertIsNotNone(result)
            self.assertTrue(expected_path.exists())

        self.assertEqual(llm.system_prompts, ["CUSTOM POC SYSTEM PROMPT"])
        self.assertEqual(fake.calls[-1], ("run_test_class", "com.example.security.SQLI_01GeneratedPocTest", "com.example.security.SqlInjectionService", ["-Dcustom.flag=true"]))


if __name__ == "__main__":
    unittest.main()
