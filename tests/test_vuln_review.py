"""人工采纳记录回填的单元测试。"""

import json
import tempfile
import unittest
from pathlib import Path

from agent.vuln.models import VulnEvalResult, VulnStage
from agent.vuln.review import apply_reviews, load_reviews


def _result(sample_id: str) -> VulnEvalResult:
    return VulnEvalResult(
        sample_id=sample_id,
        title=sample_id,
        cwe="CWE-89",
        severity="High",
        is_false_positive=False,
        expected_action="patch_applied",
        actual_action="patch_applied",
        pass_at_1=True,
        pass_within_k=True,
        attempts_used=1,
        max_retries=3,
        final_stage=VulnStage.PASSED,
        business_test_passed=True,
        poc_test_passed=True,
        rescan_cleared=True,
        destructive_patch=False,
        diff_lines=2,
        adoption=True,
        total_duration_ms=10,
        prompt_tokens=10,
        completion_tokens=10,
        cost_usd=0.0,
    )


class ReviewTests(unittest.TestCase):
    def test_loads_wrapped_and_bool_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reviews.json"
            path.write_text(
                json.dumps({"reviews": {"A-1": True, "A-2": {"adopted": False, "reviewer": "alice"}}}),
                encoding="utf-8",
            )
            reviews = load_reviews(path)

        self.assertTrue(reviews["A-1"].adopted)
        self.assertFalse(reviews["A-2"].adopted)
        self.assertEqual(reviews["A-2"].reviewer, "alice")

    def test_apply_reviews_overrides_gate_adoption(self) -> None:
        results = [_result("A-1"), _result("A-2")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reviews.json"
            path.write_text(json.dumps({"A-1": {"adopted": False, "note": "needs rework"}}), encoding="utf-8")
            reviews = load_reviews(path)

        apply_reviews(results, reviews)

        self.assertFalse(results[0].adoption)
        self.assertEqual(results[0].adoption_source, "manual")
        self.assertEqual(results[0].review_note, "needs rework")
        self.assertTrue(results[1].adoption)
        self.assertEqual(results[1].adoption_source, "gate")


if __name__ == "__main__":
    unittest.main()
