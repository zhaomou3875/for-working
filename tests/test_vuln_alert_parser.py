"""漏洞样本清单解析的单元测试。"""

import unittest
from pathlib import Path

from agent.vuln.alert_parser import load_samples

PROJECT_DIR = Path(__file__).resolve().parents[1] / "target-java-app"


class AlertParserTests(unittest.TestCase):
    def test_loads_all_samples_with_code_snippets(self) -> None:
        samples = load_samples(project_dir=PROJECT_DIR)
        self.assertEqual(len(samples), 7)
        sqli = next(sample for sample in samples if sample.sample_id == "SQLI-01")
        self.assertIn("SELECT username", sqli.alert.code_snippet)
        self.assertEqual(sqli.alert.cwe, "CWE-89")
        self.assertFalse(sqli.is_false_positive)

    def test_marks_false_positive_samples(self) -> None:
        samples = load_samples(project_dir=PROJECT_DIR)
        negative_ids = {sample.sample_id for sample in samples if sample.is_false_positive}
        self.assertEqual(negative_ids, {"FP-SQL-01", "FP-PATH-01"})

    def test_sample_filter(self) -> None:
        samples = load_samples(project_dir=PROJECT_DIR, sample_filter="SQLI-01")
        self.assertEqual([sample.sample_id for sample in samples], ["SQLI-01"])


if __name__ == "__main__":
    unittest.main()
