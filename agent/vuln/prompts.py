"""漏洞修复 Prompt 构造：告警上下文、CWE 模板、源码与复扫反馈的组装。"""

from __future__ import annotations

from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate, format_template_for_prompt

VULN_SYSTEM_PROMPT = """You are a senior Java security engineer responsible for repairing SAST findings in a Spring Boot codebase.

Your task has two possible outcomes:
1. FALSE POSITIVE: if the reported code is already safe (for example the input is constrained by an enum/allowlist, a PreparedStatement is already used, or a path is normalized and prefix-checked), output exactly:
NO_ACTION_NEEDED
Do not output any explanation, markdown fence or code in that case.
2. REAL VULNERABILITY: output ONLY the complete corrected Java source file inside a single ```java ... ``` block.

Hard rules:
- Preserve every public/protected method and its signature. Do not delete business functionality, return fake constants, or add empty implementations to silence the scanner.
- Preserve the original business behavior for legitimate inputs, including return types and exception semantics.
- Follow the provided CWE repair template: use its recommended secure APIs and avoid every listed anti-pattern.
- The file must compile with Java 17 using only the dependencies already present in the project.
- Include only imports for classes that are actually used. Spring Boot 3 uses the jakarta.* namespace; never import javax.annotation.*.
- Do not rename the class or package.
"""


def _append_acceptance_tests(parts: list[str], business_test_code: str, security_test_code: str) -> None:
    """把现有业务回归与 PoC 测试源码作为不可修改的验收契约附进 Prompt。"""
    if not business_test_code and not security_test_code:
        return
    parts.append("")
    parts.append("## Existing Acceptance Tests (must pass; NEVER modify or weaken these tests)")
    if business_test_code:
        parts.extend(["### Business regression test", "```java", business_test_code.strip(), "```"])
    if security_test_code:
        parts.extend(["### Security PoC attack test", "```java", security_test_code.strip(), "```"])


def build_initial_prompt(
    sample: VulnSample,
    alert: VulnAlert,
    template: RuleTemplate | None,
    source_code: str,
    business_test_code: str = "",
    security_test_code: str = "",
) -> str:
    """构造首轮漏洞修复提示词。"""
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
            "```java",
            source_code.strip(),
            "```",
        ]
    )
    _append_acceptance_tests(parts, business_test_code, security_test_code)
    parts.extend(
        [
            "",
            "Decide whether this alert is a false positive. If it is real, return the complete repaired Java file.",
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
) -> str:
    """构造自我修复提示词：把上一轮补丁与精确的验证失败原因喂回模型。"""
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
        "```java",
        _clip_previous_patch(previous_patch),
        "```",
        "",
        "## Original Vulnerable Source (authoritative baseline)",
        "```java",
        original_source.strip(),
        "```",
    ]
    _append_acceptance_tests(parts, business_test_code, security_test_code)
    parts.extend(
        [
            "",
            "Return the complete corrected Java source file inside one ```java block.",
            "If the alert is actually a false positive, output exactly NO_ACTION_NEEDED.",
        ]
    )
    return "\n".join(parts)
