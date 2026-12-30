"""M2 困难样本基准的轻量测试：夹具一致性、对比报告生成与 CLI 参数。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent.cli import build_parser as build_cli_parser
from agent.vuln.m2_benchmark import (
    DEFAULT_HARD_DATASET,
    DEFAULT_HARD_MOCK_FIXTURES,
    DEFAULT_HARD_REVIEW_FIXTURES,
    DEFAULT_HIDDEN_TESTS_DIR,
    _hidden_test_mapping,
    build_comparison,
    build_parser,
    write_comparison,
)


class HardCaseFixtureTests(unittest.TestCase):
    def test_hard_dataset_targets_path_and_ssrf_with_hidden_tests(self) -> None:
        payload = json.loads(DEFAULT_HARD_DATASET.read_text(encoding="utf-8"))
        ids = [sample["sample_id"] for sample in payload["samples"]]
        self.assertEqual(ids, ["PATH-01", "SSRF-01"])
        mapping = _hidden_test_mapping(DEFAULT_HARD_DATASET)
        self.assertEqual(mapping["PATH-01"], "com.example.security.FileDownloadServiceReviewPocTest")
        self.assertEqual(mapping["SSRF-01"], "com.example.security.UrlFetchServiceReviewPocTest")
        for fqcn in mapping.values():
            self.assertTrue((DEFAULT_HIDDEN_TESTS_DIR / f"{fqcn.split('.')[-1]}.java").is_file())

    def test_mock_hard_candidates_have_two_attempts_and_flaw_markers(self) -> None:
        for sample_id in ("PATH-01", "SSRF-01"):
            attempt1 = (DEFAULT_HARD_MOCK_FIXTURES / sample_id / "attempt-1.java").read_text(encoding="utf-8")
            attempt2 = (DEFAULT_HARD_MOCK_FIXTURES / sample_id / "attempt-2.java").read_text(encoding="utf-8")
            self.assertNotEqual(attempt1, attempt2)
        path_flawed = (DEFAULT_HARD_MOCK_FIXTURES / "PATH-01" / "attempt-1.java").read_text(encoding="utf-8")
        self.assertIn('contains("..")', path_flawed)
        self.assertNotIn("startsWith", path_flawed)
        path_safe = (DEFAULT_HARD_MOCK_FIXTURES / "PATH-01" / "attempt-2.java").read_text(encoding="utf-8")
        self.assertIn("startsWith", path_safe)
        ssrf_flawed = (DEFAULT_HARD_MOCK_FIXTURES / "SSRF-01" / "attempt-1.java").read_text(encoding="utf-8")
        self.assertIn("BLOCKED_IP_LITERALS", ssrf_flawed)
        self.assertNotIn("isLoopbackAddress", ssrf_flawed)
        ssrf_safe = (DEFAULT_HARD_MOCK_FIXTURES / "SSRF-01" / "attempt-2.java").read_text(encoding="utf-8")
        self.assertIn("isLoopbackAddress", ssrf_safe)

    def test_review_fixtures_reference_the_hidden_reproduction_tests(self) -> None:
        mapping = _hidden_test_mapping(DEFAULT_HARD_DATASET)
        path_fixture = json.loads(
            (DEFAULT_HARD_REVIEW_FIXTURES / "PATH-01" / "security_semantic.json").read_text(encoding="utf-8")
        )
        ssrf_fixture = json.loads(
            (DEFAULT_HARD_REVIEW_FIXTURES / "SSRF-01" / "adversarial_poc.json").read_text(encoding="utf-8")
        )
        path_verification = path_fixture["findings"][0]["verification"]
        ssrf_verification = ssrf_fixture["findings"][0]["verification"]
        self.assertEqual(path_verification["test_fqcn"], mapping["PATH-01"])
        self.assertEqual(ssrf_verification["test_fqcn"], mapping["SSRF-01"])
        self.assertEqual(path_verification["kind"], "security_test")
        self.assertEqual(ssrf_verification["kind"], "security_test")
        self.assertIn("tempDir", path_verification["test_code"])
        self.assertIn("[::1]", ssrf_verification["test_code"])

    def test_default_review_fixture_contains_only_an_advisory_note(self) -> None:
        fixture = Path(__file__).resolve().parents[1] / "agent" / "vuln" / "fixtures" / "reviews" / "SQLI-01" / "regression_compatibility.json"
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        for finding in payload["findings"]:
            self.assertEqual(finding["verification"]["kind"], "none")


class ComparisonReportTests(unittest.TestCase):
    def _mode(self, mode: str, four_gate: int, hidden: int, verified: int, rounds: int, findings: list[int]) -> dict:
        sample_defs = [
            ("PATH-01", "CWE-22", "com.example.security.FileDownloadServiceReviewPocTest"),
            ("SSRF-01", "CWE-918", "com.example.security.UrlFetchServiceReviewPocTest"),
        ]
        samples = []
        for index, (sample_id, cwe, fqcn) in enumerate(sample_defs):
            sample_hidden = index < hidden
            sample_verified = index < verified
            samples.append(
                {
                    "sample_id": sample_id,
                    "cwe": cwe,
                    "four_gate_passed": index < four_gate,
                    "hidden_test_passed": sample_hidden,
                    "hidden_test_fqcn": fqcn,
                    "hidden_test_failures": [] if sample_hidden else [{"test": "blocksBypass", "message": "Expecting code to raise"}],
                    "verified_repair": sample_verified,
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

    def test_build_and_write_comparison(self) -> None:
        single = self._mode("single_agent", 2, 0, 0, 0, [0, 0, 0])
        multi = self._mode("multi_agent", 2, 2, 2, 4, [2, 0, 2])
        payload = build_comparison(single, multi, engine="builtin")
        self.assertEqual(payload["comparison"]["hidden_test_pass_delta"], 2)
        self.assertEqual(payload["comparison"]["verified_repair_delta"], 2)
        self.assertEqual(payload["comparison"]["extra_tokens"], 1500)

        with tempfile.TemporaryDirectory() as tmp:
            json_path, md_path = write_comparison(Path(tmp), payload, label="unit")
            self.assertEqual(json_path.name, "m2_single_vs_multi_unit.json")
            md = md_path.read_text(encoding="utf-8")
            self.assertIn("# M2 Single-Agent vs Multi-Agent Comparison", md)
            self.assertIn("`single_agent` | 2/2 | 0/2 | 0/2", md)
            self.assertIn("`multi_agent` | 2/2 | 2/2 | 2/2", md)
            self.assertIn("blocksBypass", md)
            self.assertIn("review_verification -> passed", md)
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["definition"]["verified_repair"], "four_gate_passed AND hidden_test_passed")


class CliFlagTests(unittest.TestCase):
    def test_vuln_cli_accepts_multi_agent_flags(self) -> None:
        args = build_cli_parser().parse_args(
            [
                "--mode",
                "vuln",
                "--mock",
                "--multi-agent",
                "--review-fixtures",
                "some/reviews",
                "--mock-fixtures",
                "some/mock",
            ]
        )
        self.assertTrue(args.multi_agent)
        self.assertEqual(args.review_fixtures, Path("some/reviews"))
        self.assertEqual(args.mock_fixtures, Path("some/mock"))

    def test_vuln_cli_defaults_to_single_agent(self) -> None:
        args = build_cli_parser().parse_args(["--mode", "vuln", "--mock"])
        self.assertFalse(args.multi_agent)
        self.assertIsNone(args.review_fixtures)
        self.assertIsNone(args.mock_fixtures)

    def test_benchmark_parser_defaults(self) -> None:
        args = build_parser().parse_args([])
        self.assertEqual(args.dataset, DEFAULT_HARD_DATASET)
        self.assertEqual(args.mock_fixtures, DEFAULT_HARD_MOCK_FIXTURES)
        self.assertEqual(args.review_fixtures, DEFAULT_HARD_REVIEW_FIXTURES)
        self.assertEqual(args.hidden_tests, DEFAULT_HIDDEN_TESTS_DIR)
        self.assertEqual(args.rescan_engine, "builtin")


if __name__ == "__main__":
    unittest.main()
