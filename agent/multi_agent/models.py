"""多 Agent 审查运行时数据模型（请求、审查输出与角色配置）。"""

from __future__ import annotations

from dataclasses import dataclass, field

from agent.adapters.base import DEFAULT_LANGUAGE_PROFILE, LanguageProfile
from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate
from agent.vuln.state import ReviewFinding


@dataclass(frozen=True)
class ReviewerSpec:
    """一个独立审查 Agent 的身份与关注方向。"""

    name: str
    title: str
    focus: str
    system_prompt: str


@dataclass
class ReviewRequest:
    """三个审查 Agent 共享的只读候选补丁上下文（彼此不共享各自发现）。"""

    sample: VulnSample
    alert: VulnAlert
    template: RuleTemplate | None
    original_source: str
    candidate_source: str
    candidate_diff: str
    business_test_code: str = ""
    security_test_code: str = ""
    language_profile: LanguageProfile = DEFAULT_LANGUAGE_PROFILE


@dataclass
class ReviewAgentOutput:
    """单个审查 Agent 的输出与调用统计。"""

    agent: str
    findings: list[ReviewFinding] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    parse_ok: bool = True
    error: str = ""


@dataclass
class ReviewPanelOutput:
    """一次并行扇出后的全部审查 Agent 输出。"""

    outputs: list[ReviewAgentOutput] = field(default_factory=list)

    @property
    def findings(self) -> list[ReviewFinding]:
        return [finding for output in self.outputs if output.parse_ok for finding in output.findings]

    @property
    def prompt_tokens(self) -> int:
        return sum(output.prompt_tokens for output in self.outputs)

    @property
    def completion_tokens(self) -> int:
        return sum(output.completion_tokens for output in self.outputs)
