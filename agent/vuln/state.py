"""M2 多 Agent 协同审查的统一状态 Schema：审查发现三态、闸门结果与共享状态。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from agent.models import CompileErrorDetail, TestFailureDetail
from agent.vuln.models import ScanFinding


class FindingStatus(str, Enum):
    """审查发现经过验证层后的三态结论。"""

    VERIFIED = "verified"
    ADVISORY = "advisory"
    REJECTED = "rejected"


class VerificationKind(str, Enum):
    """审查发现可提供的可执行验证方式。"""

    SECURITY_TEST = "security_test"
    REGRESSION_TEST = "regression_test"
    SAST_RULE = "sast_rule"
    NONE = "none"


@dataclass
class ReviewFinding:
    """单个审查 Agent 提出的结构化发现。"""

    finding_id: str
    source_agent: str
    file_path: str
    line: int
    summary: str
    severity: str = "medium"
    evidence: str = ""
    reproduction: str = ""
    suggested_fix: str = ""
    status: FindingStatus = FindingStatus.ADVISORY
    verification_kind: str = VerificationKind.NONE.value
    verification_test_fqcn: str = ""
    verification_test_code: str = ""
    verification_cwe: str = ""
    verification_rule_id: str = ""
    verdict_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "source_agent": self.source_agent,
            "file_path": self.file_path,
            "line": self.line,
            "summary": self.summary,
            "severity": self.severity,
            "evidence": self.evidence,
            "reproduction": self.reproduction,
            "suggested_fix": self.suggested_fix,
            "status": self.status.value,
            "verification_kind": self.verification_kind,
            "verification_test_fqcn": self.verification_test_fqcn,
            "verification_test_code": self.verification_test_code,
            "verification_cwe": self.verification_cwe,
            "verification_rule_id": self.verification_rule_id,
            "verdict_reason": self.verdict_reason,
        }


@dataclass
class GateResult:
    """单次确定性闸门结果，保留与现有沙箱/扫描器一致的结构化失败信息。"""

    gate: str
    passed: bool
    summary: str = ""
    compile_errors: list[CompileErrorDetail] = field(default_factory=list)
    test_failures: list[TestFailureDetail] = field(default_factory=list)
    rescan_findings: list[ScanFinding] = field(default_factory=list)
    raw_output_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "passed": self.passed,
            "summary": self.summary,
            "compile_errors": [asdict(error) for error in self.compile_errors],
            "test_failures": [asdict(failure) for failure in self.test_failures],
            "rescan_findings": [asdict(finding) for finding in self.rescan_findings],
            "raw_output_tail": self.raw_output_tail,
        }


@dataclass
class RepairState:
    """多 Agent 协同修复轮次之间共享的唯一状态对象。"""

    round: int = 0
    candidate_diff: str = ""
    gate_results: dict[str, GateResult] = field(default_factory=dict)
    verified_issues: list[ReviewFinding] = field(default_factory=list)
    advisory_notes: list[ReviewFinding] = field(default_factory=list)
    rejected_findings: list[ReviewFinding] = field(default_factory=list)
    budget_left: int = 0

    def record_finding(self, finding: ReviewFinding) -> None:
        if finding.status == FindingStatus.VERIFIED:
            self.verified_issues.append(finding)
        elif finding.status == FindingStatus.REJECTED:
            self.rejected_findings.append(finding)
        else:
            self.advisory_notes.append(finding)

    def record_gate(self, result: GateResult) -> None:
        self.gate_results[result.gate] = result

    def to_dict(self) -> dict[str, Any]:
        return {
            "round": self.round,
            "candidate_diff": self.candidate_diff,
            "gate_results": {name: result.to_dict() for name, result in self.gate_results.items()},
            "verified_issues": [finding.to_dict() for finding in self.verified_issues],
            "advisory_notes": [finding.to_dict() for finding in self.advisory_notes],
            "rejected_findings": [finding.to_dict() for finding in self.rejected_findings],
            "budget_left": self.budget_left,
        }
