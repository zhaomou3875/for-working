"""M2 统一状态 Schema 单元测试：字段、三态分流与 JSON 序列化。"""

import json
import unittest
from dataclasses import fields

from agent.models import CompileErrorDetail, TestFailureDetail
from agent.vuln.models import ScanFinding
from agent.vuln.state import FindingStatus, GateResult, RepairState, ReviewFinding


class RepairStateTests(unittest.TestCase):
    def test_state_schema_contains_required_fields(self) -> None:
        state = RepairState()
        self.assertEqual(
            {field.name for field in fields(RepairState)},
            {
                "round",
                "candidate_diff",
                "gate_results",
                "verified_issues",
                "advisory_notes",
                "rejected_findings",
                "budget_left",
            },
        )
        self.assertEqual(state.round, 0)
        self.assertEqual(state.candidate_diff, "")
        self.assertEqual(state.gate_results, {})
        self.assertEqual(state.verified_issues, [])
        self.assertEqual(state.advisory_notes, [])
        self.assertEqual(state.rejected_findings, [])
        self.assertEqual(state.budget_left, 0)

    def test_record_finding_routes_three_statuses(self) -> None:
        state = RepairState()
        verified = ReviewFinding("f1", "security-reviewer", "A.java", 10, "still injectable", status=FindingStatus.VERIFIED)
        advisory = ReviewFinding("f2", "style-reviewer", "A.java", 12, "prefer naming", status=FindingStatus.ADVISORY)
        rejected = ReviewFinding("f3", "regression-reviewer", "A.java", 15, "possible NPE", status=FindingStatus.REJECTED)

        state.record_finding(verified)
        state.record_finding(advisory)
        state.record_finding(rejected)

        self.assertEqual(state.verified_issues, [verified])
        self.assertEqual(state.advisory_notes, [advisory])
        self.assertEqual(state.rejected_findings, [rejected])

    def test_record_gate_and_to_dict_are_json_serializable(self) -> None:
        state = RepairState(round=2, candidate_diff="diff --git a/A.java b/A.java", budget_left=1)
        gate = GateResult(
            gate="compile",
            passed=False,
            summary="compile failed",
            compile_errors=[CompileErrorDetail("A.java", 4, 2, "cannot find symbol", "return x;")],
            test_failures=[TestFailureDetail("ATest", "testX", "AssertionError", "boom", "trace")],
            rescan_findings=[ScanFinding("java/security/sql-injection", "CWE-89", 9, "sql", "stmt.execute")],
            raw_output_tail="tail",
        )
        state.record_gate(gate)
        finding = ReviewFinding("f1", "security-reviewer", "A.java", 10, "still injectable", status=FindingStatus.VERIFIED)
        state.record_finding(finding)

        payload = state.to_dict()
        self.assertEqual(payload["round"], 2)
        self.assertEqual(payload["candidate_diff"], "diff --git a/A.java b/A.java")
        self.assertEqual(payload["budget_left"], 1)
        self.assertEqual(set(payload["gate_results"]), {"compile"})
        self.assertEqual(payload["gate_results"]["compile"]["passed"], False)
        self.assertEqual(payload["gate_results"]["compile"]["compile_errors"][0]["line"], 4)
        self.assertEqual(payload["verified_issues"][0]["status"], "verified")
        self.assertEqual(payload["advisory_notes"], [])
        self.assertEqual(payload["rejected_findings"], [])
        json.dumps(payload)


if __name__ == "__main__":
    unittest.main()
