"""漏洞修复轻量 SAST 扫描器的单元测试。"""

import unittest
from pathlib import Path

from agent.vuln.security_scanner import SecurityScanner

BASELINE_DIR = Path(__file__).resolve().parents[1] / "agent" / "vuln" / "fixtures" / "baseline"
MOCK_DIR = Path(__file__).resolve().parents[1] / "agent" / "vuln" / "fixtures" / "mock"


class SecurityScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = SecurityScanner()

    def _scan(self, path: Path) -> list:
        return self.scanner.scan_source(path.read_text(encoding="utf-8"))

    def test_detects_each_positive_sample(self) -> None:
        """5 个漏洞样本都必须被对应 CWE 规则命中。"""
        expectations = {
            "SqlInjectionService.java": "CWE-89",
            "FileDownloadService.java": "CWE-22",
            "UrlFetchService.java": "CWE-918",
            "SpelEvalService.java": "CWE-94",
            "JwtSecretProvider.java": "CWE-798",
        }
        for file_name, cwe in expectations.items():
            with self.subTest(file_name=file_name):
                findings = self._scan(BASELINE_DIR / "src" / "main" / "java" / "com" / "example" / "security" / file_name)
                self.assertIn(cwe, [finding.cwe for finding in findings])

    def test_fixed_mock_patches_clear_target_rules(self) -> None:
        """修复后的补丁必须能通过目标 CWE 的复扫。"""
        expectations = {
            "SQLI-01": "CWE-89",
            "PATH-01": "CWE-22",
            "SSRF-01": "CWE-918",
            "SPEL-01": "CWE-94",
            "SECRET-01": "CWE-798",
        }
        for sample_id, cwe in expectations.items():
            with self.subTest(sample_id=sample_id):
                findings = self._scan(MOCK_DIR / sample_id / "attempt-2.java")
                self.assertNotIn(cwe, [finding.cwe for finding in findings])

    def test_negative_safe_file_sample_passes_path_rule(self) -> None:
        """已做 normalize + startsWith 的负样本不应被路径遍历规则再次命中。"""
        findings = self._scan(BASELINE_DIR / "src" / "main" / "java" / "com" / "example" / "security" / "SafeFileService.java")
        self.assertNotIn("CWE-22", [finding.cwe for finding in findings])


if __name__ == "__main__":
    unittest.main()
