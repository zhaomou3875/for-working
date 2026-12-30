"""漏洞修复流水线的核心数据模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from agent.models import CompileErrorDetail, TestFailureDetail


class VulnStage(str, Enum):
    """漏洞修复流程的各个确定性验证阶段。"""

    FALSE_POSITIVE_CHECK = "false_positive_check"
    PATCH_GUARD = "patch_guard"
    COMPILE = "compile"
    BUSINESS_REGRESSION = "business_regression"
    RESCAN = "rescan"
    POC_VERIFICATION = "poc_verification"
    REVIEW_VERIFICATION = "review_verification"
    NO_ACTION_NEEDED = "no_action_needed"
    PASSED = "passed"
    LLM_ERROR = "llm_error"


class RepairAction(str, Enum):
    """模型对漏洞告警给出的处置动作。"""

    NO_ACTION_NEEDED = "no_action_needed"
    PATCH_APPLIED = "patch_applied"
    FAILED = "failed"


@dataclass
class VulnAlert:
    """一条待修复的 SAST 漏洞告警（统一从样本清单或扫描报告归一化而来）。"""

    rule_id: str
    cwe: str
    severity: str
    file_path: str
    line: int
    message: str
    code_snippet: str = ""
    root_cause: str = ""


@dataclass
class VulnSample:
    """安全靶场中的一个评测样本（正样本为真漏洞，负样本为扫描器误报）。"""

    sample_id: str
    title: str
    cwe: str
    owasp: str
    severity: str
    source_file: str
    fqcn: str
    alert: VulnAlert
    is_false_positive: bool
    business_test: str
    security_test: str

    @property
    def expected_action(self) -> str:
        return RepairAction.NO_ACTION_NEEDED.value if self.is_false_positive else RepairAction.PATCH_APPLIED.value


@dataclass
class ScanFinding:
    """轻量 SAST 规则扫描器命中的一条风险。"""

    rule_id: str
    cwe: str
    line: int
    message: str
    evidence: str = ""


@dataclass
class RepairAttemptTrace:
    """单轮修复尝试的完整追踪记录。"""

    attempt: int
    stage_reached: VulnStage
    passed: bool
    duration_ms: int
    action: str = RepairAction.FAILED.value
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    guard_issues: list[str] = field(default_factory=list)
    compile_errors: list[CompileErrorDetail] = field(default_factory=list)
    business_failures: list[TestFailureDetail] = field(default_factory=list)
    poc_failures: list[TestFailureDetail] = field(default_factory=list)
    rescan_findings: list[ScanFinding] = field(default_factory=list)
    feedback_sent: str = ""
    diff_lines: int = 0
    patch_code: str = ""
    review_verified_count: int = 0
    review_advisory_count: int = 0
    review_rejected_count: int = 0
    review_findings: list[dict[str, Any]] = field(default_factory=list)
    review_agent_errors: list[str] = field(default_factory=list)
    needs_human: bool = False


@dataclass
class VulnEvalResult:
    """单个漏洞样本的最终评测结果。"""

    sample_id: str
    title: str
    cwe: str
    severity: str
    is_false_positive: bool
    expected_action: str
    actual_action: str
    pass_at_1: bool
    pass_within_k: bool
    attempts_used: int
    max_retries: int
    final_stage: VulnStage
    business_test_passed: bool | None
    poc_test_passed: bool | None
    rescan_cleared: bool | None
    destructive_patch: bool
    diff_lines: int
    adoption: bool
    total_duration_ms: int
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    root_cause: str = ""
    adoption_source: str = "gate"
    reviewer: str = ""
    review_note: str = ""
    poc_generated: bool = False
    poc_generation_attempts: int = 0
    poc_valid_on_vulnerable: bool = False
    generated_poc_fqcn: str = ""
    traces: list[RepairAttemptTrace] = field(default_factory=list)
    needs_human: bool = False
    review_rounds: int = 0
    review_verified_count: int = 0
    review_advisory_count: int = 0
    review_rejected_count: int = 0
    review_findings: list[dict[str, Any]] = field(default_factory=list)
    review_agent_errors: list[str] = field(default_factory=list)
    repair_state: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
