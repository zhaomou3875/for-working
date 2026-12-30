"""漏洞修复 Prompt 构造：告警上下文、CWE 模板、源码与复扫反馈的组装。"""

from __future__ import annotations

from agent.adapters.base import DEFAULT_LANGUAGE_PROFILE, LanguageProfile
from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate, format_template_for_prompt

VULN_SYSTEM_PROMPT = DEFAULT_LANGUAGE_PROFILE.repair_system_prompt


def _append_acceptance_tests(
    parts: list[str],
    business_test_code: str,
    security_test_code: str,
    profile: LanguageProfile,
) -> None:
    """把现有业务回归与 PoC 测试源码作为不可修改的验收契约附进 Prompt。"""
    if not business_test_code and not security_test_code:
        return
    parts.append("")
    parts.append("## Existing Acceptance Tests (must pass; NEVER modify or weaken these tests)")
    if business_test_code:
        parts.extend(["### Business regression test", f"```{profile.code_fence}", business_test_code.strip(), "```"])
    if security_test_code:
        parts.extend(["### Security PoC attack test", f"```{profile.code_fence}", security_test_code.strip(), "```"])


def build_initial_prompt(
    sample: VulnSample,
    alert: VulnAlert,
    template: RuleTemplate | None,
    source_code: str,
    business_test_code: str = "",
    security_test_code: str = "",
    language_profile: LanguageProfile | None = None,
) -> str:
    """构造首轮漏洞修复提示词。"""
    profile = language_profile or DEFAULT_LANGUAGE_PROFILE
    parts = [
        f"## SAST Alert: {sample.sample_id} — {sample.title}",
        f"- CWE: `{alert.cwe}`",
        f"- OWASP: `{sample.owasp}`",
        f"- Severity: `{alert.severity}`",
        f"- Rule: `{alert.rule_id}`",
        f"- File: `{alert.file_path}` line {alert.line}",
        f"- Message: {alert.message}",
    ]
    if alert.code_snippet:
        parts.append(f"- Flagged code: `{alert.code_snippet}`")
    if alert.root_cause:
        parts.append(f"- Root cause: {alert.root_cause}")
    parts.extend(
        [
            "",
            "## CWE Repair Template",
            format_template_for_prompt(template),
            "",
            "## Full Source File (vulnerable baseline)",
            f"```{profile.code_fence}",
            source_code.strip(),
            "```",
        ]
    )
    _append_acceptance_tests(parts, business_test_code, security_test_code, profile)
    parts.extend(
        [
            "",
            f"Decide whether this alert is a false positive. If it is real, return the complete repaired {profile.language_label} file.",
        ]
    )
    return "\n".join(parts)


def _clip_previous_patch(previous_patch: str, max_chars: int = 4000) -> str:
    """限制上一轮补丁长度，避免小上下文本地模型在重试时超出 num_ctx。"""
    text = previous_patch.strip()
    if len(text) <= max_chars:
        return text
    head = max_chars // 2
    tail = max_chars // 4
    return f"{text[:head]}\n... [middle truncated to fit local model context] ...\n{text[-tail:]}"


def build_repair_prompt(
    sample: VulnSample,
    alert: VulnAlert,
    template: RuleTemplate | None,
    original_source: str,
    previous_patch: str,
    feedback: str,
    attempt: int,
    business_test_code: str = "",
    security_test_code: str = "",
    language_profile: LanguageProfile | None = None,
) -> str:
    """构造自我修复提示词：把上一轮补丁与精确的验证失败原因喂回模型。"""
    profile = language_profile or DEFAULT_LANGUAGE_PROFILE
    parts = [
        f"Your previous repair for `{sample.sample_id}` failed deterministic verification (attempt {attempt}).",
        "",
        "## Verification Feedback (fix ALL issues below)",
        feedback.strip(),
        "",
        "## CWE Repair Template",
        format_template_for_prompt(template),
        "",
        "## Previous Patch (do not repeat its mistake)",
        f"```{profile.code_fence}",
        _clip_previous_patch(previous_patch),
        "```",
        "",
        "## Original Vulnerable Source (authoritative baseline)",
        f"```{profile.code_fence}",
        original_source.strip(),
        "```",
    ]
    _append_acceptance_tests(parts, business_test_code, security_test_code, profile)
    parts.extend(
        [
            "",
            f"Return the complete corrected {profile.language_label} source file inside one ```{profile.code_fence} block.",
            "If the alert is actually a false positive, output exactly NO_ACTION_NEEDED.",
        ]
    )
    return "\n".join(parts)
