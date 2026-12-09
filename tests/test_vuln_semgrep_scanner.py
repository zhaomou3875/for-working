"""Semgrep 复扫适配器与规则库的单元测试。"""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.vuln.semgrep_scanner import DEFAULT_SEMGREP_RULES, SemgrepScanner, SemgrepUnavailableError


class SemgrepScannerTests(unittest.TestCase):
    def test_bundled_rules_cover_all_benchmark_cwes(self) -> None:
        text = DEFAULT_SEMGREP_RULES.read_text(encoding="utf-8")
        for cwe in [
            "CWE-89",
            "CWE-22",
            "CWE-918",
            "CWE-94",
            "CWE-798",
            "CWE-79",
            "CWE-78",
            "CWE-502",
            "CWE-611",
            "CWE-284",
            "CWE-327",
            "CWE-601",
            "CWE-209",
            "CWE-117",
        ]:
            self.assertIn(f'cwe: "{cwe}"', text)

    def test_raises_clear_error_when_semgrep_is_missing(self) -> None:
        with patch("agent.vuln.semgrep_scanner.shutil.which", return_value=None):
            with self.assertRaises(SemgrepUnavailableError):
                SemgrepScanner(project_dir=Path("."), semgrep_bin=None)

    def test_normalizes_sarif_and_filters_other_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "src" / "main" / "java" / "com" / "example" / "Foo.java"
            source.parent.mkdir(parents=True)
            source.write_text("class Foo {}\n", encoding="utf-8")
            config = root / "rules.yml"
            config.write_text("rules: []\n", encoding="utf-8")

            def fake_run(command, **kwargs):
                output_path = Path(command[command.index("--output") + 1])
                payload = {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {
                                "driver": {
                                    "rules": [
                                        {
                                            "id": "java.security.test",
                                            "properties": {"tags": ["CWE-89"]},
                                        }
                                    ]
                                }
                            },
                            "results": [
                                {
                                    "ruleId": "java.security.test",
                                    "message": {"text": "SQL injection"},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "Foo.java"},
                                                "region": {"startLine": 3},
                                            }
                                        }
                                    ],
                                },
                                {
                                    "ruleId": "java.security.test",
                                    "message": {"text": "Other file"},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "Bar.java"},
                                                "region": {"startLine": 7},
                                            }
                                        }
                                    ],
                                },
                            ],
                        }
                    ],
                }
                output_path.write_text(json.dumps(payload), encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, "", "")

            scanner = SemgrepScanner(
                project_dir=root,
                config_path=config,
                semgrep_bin="semgrep",
            )
            with patch("agent.vuln.semgrep_scanner.subprocess.run", side_effect=fake_run):
                findings = scanner.scan_file(source)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].cwe, "CWE-89")
            self.assertEqual(findings[0].line, 3)


if __name__ == "__main__":
    unittest.main()
