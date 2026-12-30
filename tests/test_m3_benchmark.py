"""M3 Python 基准夹具一致性与多语言对比报告测试。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent.vuln.alert_parser import load_samples
from agent.vuln.m2_benchmark import (
    _hidden_test_mapping,
    build_comparison,
    build_parser,
    write_comparison,
)
from agent.vuln.orchestrator import (
    DEFAULT_PYTHON_BASELINE_DIR,
    DEFAULT_PYTHON_DATASET_PATH,
    DEFAULT_PYTHON_MOCK_FIXTURES_DIR,
    DEFAULT_PYTHON_REVIEW_FIXTURES_DIR,
)
from agent.vuln.rule_templates import DEFAULT_PYTHON_TEMPLATES_PATH, load_templates

ROOT = Path(__file__).resolve().parents[1]
PY_PROJECT = ROOT / "target-python-app"
HARD_DATASET = ROOT / "agent" / "vuln" / "data" / "m3_hard_cases.json"
HARD_MOCK = ROOT / "agent" / "vuln" / "fixtures" / "mock_hard_python"
HARD_REVIEWS = ROOT / "agent" / "vuln" / "fixtures" / "reviews_hard_python"
HIDDEN_PY = ROOT / "agent" / "vuln" / "fixtures" / "hidden_tests_python"


class PythonSampleFixtureTests(unittest.TestCase):
    def test_standard_python_dataset_and_fixtures_are_consistent(self) -> None:
        samples = load_samples(dataset_path=DEFAULT_PYTHON_DATASET_PATH, project_dir=PY_PROJECT)
        self.assertEqual([s.sample_id for s in samples], ["SQLI-PY-01", "CMDI-PY-01", "PATH-PY-01", "FP-SQL-PY-01"])
        for sample in samples:
            with self.subTest(sample=sample.sample_id):
                self.assertTrue((PY_PROJECT / sample.source_file).is_file())
                self.assertTrue((DEFAULT_PYTHON_BASELINE_DIR / sample.source_file).is_file())
                business_path = PY_PROJECT / Path(*sample.business_test.split(".")).with_suffix(".py")
                security_path = PY_PROJECT / Path(*sample.security_test.split(".")).with_suffix(".py")
                self.assertTrue(business_path.is_file(), business_path)
                self.assertTrue(security_path.is_file(), security_path)
                fixture_dir = DEFAULT_PYTHON_MOCK_FIXTURES_DIR / sample.sample_id
                self.assertTrue(any(fixture_dir.glob("attempt-*")), fixture_dir)
                self.assertTrue((DEFAULT_PYTHON_REVIEW_FIXTURES_DIR).is_dir())
        for name in ("sql_service.py", "command_service.py", "file_service.py", "safe_lookup.py", "report_service.py", "order_repository.py"):
            target_text = (PY_PROJECT / "app" / name).read_text(encoding="utf-8")
            baseline_text = (DEFAULT_PYTHON_BASELINE_DIR / "app" / name).read_text(encoding="utf-8")
            self.assertEqual(target_text, baseline_text, name)

    def test_python_templates_cover_python_samples_with_python_apis(self) -> None:
        templates = load_templates(DEFAULT_PYTHON_TEMPLATES_PATH)
        for cwe in ("CWE-89", "CWE-78", "CWE-22"):
            self.assertIn(cwe, templates)
        self.assertIn("sqlite3.Connection.execute", " ".join(templates["CWE-89"].recommended_apis))
        self.assertIn("subprocess.run", " ".join(templates["CWE-78"].recommended_apis))
        self.assertIn("relative_to", " ".join(templates["CWE-22"].recommended_apis))

    def test_python_semgrep_rules_file_contains_matching_rule_ids(self) -> None:
        text = (ROOT / "templates" / "semgrep_python_rules.yml").read_text(encoding="utf-8")
        for rule_id in ("python.security.sql-injection", "python.security.command-injection", "python.security.path-traversal"):
            self.assertIn(rule_id, text)
        for cwe in ("CWE-89", "CWE-78", "CWE-22"):
            self.assertIn(cwe, text)


class PythonHardCaseFixtureTests(unittest.TestCase):
    def test_hard_dataset_hidden_mapping_and_fixtures_match(self) -> None:
        payload = json.loads(HARD_DATASET.read_text(encoding="utf-8"))
        self.assertEqual([s["sample_id"] for s in payload["samples"]], ["PY-HARD-PATH-01", "PY-HARD-SQL-01"])
        mapping = _hidden_test_mapping(HARD_DATASET)
        self.assertEqual(mapping["PY-HARD-PATH-01"], "tests.test_report_service_review_poc")
        self.assertEqual(mapping["PY-HARD-SQL-01"], "tests.test_order_repository_review_poc")
        for fqcn in mapping.values():
            source = HIDDEN_PY / f"{fqcn.split('.')[-1]}.py"
            self.assertTrue(source.is_file(), source)
        report_test = (HIDDEN_PY / "test_report_service_review_poc.py").read_text(encoding="utf-8")
        sql_test = (HIDDEN_PY / "test_order_repository_review_poc.py").read_text(encoding="utf-8")
        self.assertIn("str(secret)", report_test)
        self.assertIn("CASE WHEN 1=1", sql_test)

    def test_hard_candidates_attempt_one_is_flawed_and_attempt_two_is_safe(self) -> None:
        path_flawed = (HARD_MOCK / "PY-HARD-PATH-01" / "attempt-1.py").read_text(encoding="utf-8")
        path_safe = (HARD_MOCK / "PY-HARD-PATH-01" / "attempt-2.py").read_text(encoding="utf-8")
        self.assertIn('"..\" in name', path_flawed)
        self.assertNotIn("relative_to", path_flawed)
        self.assertIn("relative_to(base)", path_safe)
        sql_flawed = (HARD_MOCK / "PY-HARD-SQL-01" / "attempt-1.py").read_text(encoding="utf-8")
        sql_safe = (HARD_MOCK / "PY-HARD-SQL-01" / "attempt-2.py").read_text(encoding="utf-8")
        self.assertIn('";" in sort_column', sql_flawed)
        self.assertNotIn("ALLOWED_SORT_COLUMNS", sql_flawed)
        self.assertIn("ALLOWED_SORT_COLUMNS", sql_safe)

    def test_python_review_fixtures_point_at_hidden_reproduction_tests(self) -> None:
        mapping = _hidden_test_mapping(HARD_DATASET)
        path_payload = json.loads(
            (HARD_REVIEWS / "PY-HARD-PATH-01" / "security_semantic.json").read_text(encoding="utf-8")
        )
        sql_payload = json.loads(
            (HARD_REVIEWS / "PY-HARD-SQL-01" / "adversarial_poc.json").read_text(encoding="utf-8")
        )
        path_verification = path_payload["findings"][0]["verification"]
        sql_verification = sql_payload["findings"][0]["verification"]
        self.assertEqual(path_verification["test_fqcn"], mapping["PY-HARD-PATH-01"])
        self.assertEqual(sql_verification["test_fqcn"], mapping["PY-HARD-SQL-01"])
        self.assertEqual(path_verification["kind"], "security_test")
        self.assertEqual(sql_verification["kind"], "security_test")
        self.assertIn("str(secret)", path_verification["test_code"])
        self.assertIn("CASE WHEN 1=1", sql_verification["test_code"])


class PythonComparisonReportTests(unittest.TestCase):
    def _mode(self, mode: str, four_gate: int, hidden: int, verified: int, rounds: int, findings: list[int]) -> dict:
        samples = []
        for index, (sample_id, cwe, fqcn) in enumerate(
            [
                ("PY-HARD-PATH-01", "CWE-22", "tests.test_report_service_review_poc"),
                ("PY-HARD-SQL-01", "CWE-89", "tests.test_order_repository_review_poc"),
            ]
        ):
            samples.append(
                {
                    "sample_id": sample_id,
                    "cwe": cwe,
                    "four_gate_passed": index < four_gate,
                    "hidden_test_passed": index < hidden,
                    "hidden_test_fqcn": fqcn,
                    "hidden_test_failures": [] if index < hidden else [{"test": "test_bypass", "message": "DID NOT RAISE ValueError"}],
                    "verified_repair": index < verified,
                    "attempts_used": 1 if mode == "single_agent" else 2,
                    "review_rounds": rounds,
                    "review_verified_count": findings[0],
                    "review_advisory_count": findings[1],
                    "review_rejected_count": findings[2],
                    "needs_human": False,
                    "final_stage": "passed",
                    "trace_stages": ["passed"] if mode == "single_agent" else ["review_verification", "passed"],
                }
            )
        return {
            "mode": mode,
            "language": "python",
            "summary": {
                "avg_attempts_per_positive": 1.0 if mode == "single_agent" else 2.0,
                "review_rounds_total": rounds,
                "review_verified_count": findings[0],
                "review_advisory_count": findings[1],
                "review_rejected_count": findings[2],
                "total_tokens": 1000 if mode == "single_agent" else 2500,
                "total_cost_usd": 0.0002 if mode == "single_agent" else 0.0005,
            },
            "four_gate_passed_count": four_gate,
            "hidden_test_total": 2,
            "hidden_test_passed_count": hidden,
            "verified_repair_count": verified,
            "samples": samples,
        }

    def test_write_comparison_uses_m3_python_title_and_filename(self) -> None:
        single = self._mode("single_agent", 2, 0, 0, 0, [0, 0, 0])
        multi = self._mode("multi_agent", 2, 2, 2, 4, [2, 0, 2])
        payload = build_comparison(single, multi, engine="builtin")
        self.assertEqual(payload["language"], "Python")
        with tempfile.TemporaryDirectory() as tmp:
            json_path, md_path = write_comparison(Path(tmp), payload, label="python")
            self.assertEqual(json_path.name, "m3_single_vs_multi_python.json")
            md = md_path.read_text(encoding="utf-8")
            self.assertIn("# M3 Single-Agent vs Multi-Agent Comparison (Python)", md)
            self.assertIn("DID NOT RAISE ValueError", md)
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["language"], "Python")

    def test_benchmark_parser_supports_baseline_dir(self) -> None:
        args = build_parser().parse_args(["--baseline-dir", "some/baseline"])
        self.assertEqual(args.baseline_dir, Path("some/baseline"))
        self.assertIsNone(build_parser().parse_args([]).baseline_dir)


if __name__ == "__main__":
    unittest.main()
