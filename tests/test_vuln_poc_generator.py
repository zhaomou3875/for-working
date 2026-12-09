"""自动 PoC 生成器的单元测试（使用假 LLM 与假 Maven 沙箱，不实际运行 Java）。"""

import tempfile
import unittest
from pathlib import Path

from agent.llm_client import LLMResponse
from agent.models import CoverageStats, TestFailureDetail
from agent.vuln.alert_parser import load_samples
from agent.vuln.poc_generator import PocGenerator


class FakeLLM:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        return LLMResponse(code=self.responses.pop(0), prompt_tokens=100, completion_tokens=20)


class FakeSandbox:
    def __init__(self, compile_results: list[tuple], run_results: list[tuple]) -> None:
        self.compile_results = list(compile_results)
        self.run_results = list(run_results)

    def test_compile(self) -> tuple[bool, list, str]:
        return self.compile_results.pop(0)

    def run_test_class(self, test_fqcn: str, target_fqcn: str, extra_args=None) -> tuple:
        return self.run_results.pop(0)


class PocGeneratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = load_samples(
            project_dir=Path(__file__).resolve().parents[1] / "target-java-app",
            sample_filter="SQLI-01",
        )[0]
        self.template = None
        self.source = "public class SqlInjectionService {}"

    @staticmethod
    def _passed() -> tuple:
        return True, [], CoverageStats(), "PASS"

    @staticmethod
    def _failed() -> tuple:
        return (
            False,
            [TestFailureDetail("SQLI_01GeneratedPocTest", "attack", "AssertionError", "attack was not blocked")],
            CoverageStats(),
            "FAIL",
        )

    def test_generates_and_accepts_test_that_fails_on_vulnerable_baseline(self) -> None:
        code = (
            "package com.example.security;\n"
            "@Tag(\"security-poc\")\n"
            "class SQLI_01GeneratedPocTest {}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            generator = PocGenerator(
                project_dir=Path(tmp),
                sandbox=FakeSandbox([(True, [], "ok")], [self._failed()]),
                llm_client=FakeLLM([code]),
                max_attempts=2,
            )
            result = generator.generate(self.sample, self.sample.alert, self.template, self.source)
            self.assertIsNotNone(result)
            assert result is not None
            self.assertTrue(result.valid_on_vulnerable)
            self.assertEqual(result.attempts, 1)
            self.assertEqual(result.test_fqcn, "com.example.security.SQLI_01GeneratedPocTest")
            self.assertTrue((Path(tmp) / "src" / "test" / "java" / "com" / "example" / "security" / "SQLI_01GeneratedPocTest.java").exists())

    def test_retries_when_generated_test_passes_on_vulnerable_baseline(self) -> None:
        code = "package com.example.security;\nclass SQLI_01GeneratedPocTest {}\n"
        with tempfile.TemporaryDirectory() as tmp:
            generator = PocGenerator(
                project_dir=Path(tmp),
                sandbox=FakeSandbox([(True, [], "ok"), (True, [], "ok")], [self._passed(), self._failed()]),
                llm_client=FakeLLM([code, code]),
                max_attempts=2,
            )
            result = generator.generate(self.sample, self.sample.alert, self.template, self.source)
            self.assertIsNotNone(result)
            assert result is not None
            self.assertEqual(result.attempts, 2)
            self.assertTrue(result.valid_on_vulnerable)

    def test_returns_none_and_removes_file_when_all_attempts_are_invalid(self) -> None:
        code = "package com.example.security;\nclass SQLI_01GeneratedPocTest {}\n"
        with tempfile.TemporaryDirectory() as tmp:
            generator = PocGenerator(
                project_dir=Path(tmp),
                sandbox=FakeSandbox([(True, [], "ok"), (True, [], "ok")], [self._passed(), self._passed()]),
                llm_client=FakeLLM([code, code]),
                max_attempts=2,
            )
            result = generator.generate(self.sample, self.sample.alert, self.template, self.source)
            self.assertIsNone(result)
            self.assertFalse(
                (Path(tmp) / "src" / "test" / "java" / "com" / "example" / "security" / "SQLI_01GeneratedPocTest.java").exists()
            )


if __name__ == "__main__":
    unittest.main()
