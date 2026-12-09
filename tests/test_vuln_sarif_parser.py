"""SARIF 多源告警解析的单元测试。"""

import unittest
from pathlib import Path

from agent.vuln.sarif_parser import parse_sarif

PROJECT_DIR = Path(__file__).resolve().parents[1] / "target-java-app"
SARIF_PATH = Path(__file__).resolve().parent / "fixtures" / "sarif_semgrep.json"


class SarifParserTests(unittest.TestCase):
    def test_parses_semgrep_style_alert(self) -> None:
        alerts = parse_sarif(SARIF_PATH, project_dir=PROJECT_DIR)
        sqli = next(alert for alert in alerts if "sqli" in alert.rule_id)

        self.assertEqual(sqli.cwe, "CWE-89")
        self.assertEqual(sqli.severity, "High")
        self.assertEqual(sqli.file_path, "src/main/java/com/example/security/SqlInjectionService.java")
        self.assertEqual(sqli.line, 27)
        self.assertIn("SELECT username", sqli.code_snippet)

    def test_parses_tag_style_cwe_and_file_uri(self) -> None:
        alerts = parse_sarif(SARIF_PATH, project_dir=PROJECT_DIR)
        xss = next(alert for alert in alerts if "xss" in alert.rule_id)

        self.assertEqual(xss.cwe, "CWE-79")
        self.assertEqual(xss.severity, "Medium")
        self.assertEqual(xss.file_path, "src/main/java/com/example/security/CommentRenderer.java")
        self.assertIn("<div", xss.code_snippet)

    def test_unknown_cwe_is_explicit(self) -> None:
        alerts = parse_sarif(SARIF_PATH, project_dir=PROJECT_DIR)
        unknown = next(alert for alert in alerts if alert.rule_id == "custom.unknown-rule")

        self.assertEqual(unknown.cwe, "CWE-UNKNOWN")
        self.assertEqual(unknown.severity, "Low")
        self.assertEqual(unknown.line, 12)


if __name__ == "__main__":
    unittest.main()
