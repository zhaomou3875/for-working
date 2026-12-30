"""多 Agent 审查与统一修复的 Prompt 构造。"""

from __future__ import annotations

from agent.multi_agent.models import ReviewRequest, ReviewerSpec
from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate, format_template_for_prompt
from agent.vuln.state import ReviewFinding

_OUTPUT_CONTRACT = """## Output Contract (strict)
Return ONLY a JSON object with this exact shape:
{
  "findings": [
    {
      "finding_id": "short-unique-id",
      "file_path": "src/main/java/...",
      "line": 1,
      "summary": "one-sentence concrete problem",
      "severity": "high|medium|low",
      "evidence": "exact code/behavior showing why this is a problem",
      "reproduction": "concrete input or steps that demonstrate it",
      "suggested_fix": "specific secure fix",
      "verification": {
        "kind": "security_test|regression_test|sast_rule|none",
        "test_fqcn": "com.example.security.UniqueReviewTest",
        "test_code": "complete Java JUnit 5 test source; escape newlines as \\n in JSON",
        "cwe": "CWE-xxx",
        "rule_id": "optional semgrep rule id"
      }
    }
  ]
}
If you find no concrete, verifiable problem, return exactly {"findings": []}. Never use markdown fences or prose outside JSON.
Execution rules for verification tests:
- Prefer an executable JUnit 5 test in package com.example.security with a unique class name ending in ReviewTest; use only JUnit 5, AssertJ, and dependencies already in the project.
- The test must PASS on a correct repair and FAIL on the current candidate when the issue is real.
- Never modify production source or existing tests. For security findings, demonstrate a concrete attack that still succeeds; for regression findings, demonstrate a concrete behavior that broke.
- Do not report style preferences, naming, refactoring, or speculative issues without a reproduction."""


def build_review_prompt(request: ReviewRequest, spec: ReviewerSpec) -> str:
    """构造独立审查 Agent 的用户 Prompt（只看候选补丁与只读上下文）。"""
    parts = [
        f"## Reviewer Role: {spec.title}",
        spec.focus,
        "",
        "## Target Finding",
        f"- Sample ID: `{request.sample.sample_id}`",
        f"- Title: {request.sample.title}",
        f"- CWE: `{request.alert.cwe}`",
        f"- Severity: `{request.alert.severity}`",
        f"- Alert rule: `{request.alert.rule_id}`",
        f"- Alert message: {request.alert.message}",
        f"- Root cause: {request.alert.root_cause or '(derive from the code)'}",
        f"- Source file: `{request.sample.source_file}`",
        "",
        "## Candidate Patch (already passed compile, business regression, SAST rescan and existing security PoC)",
        "```java",
        request.candidate_source.strip(),
        "```",
        "",
        "## Candidate Diff (original vulnerable baseline -> candidate)",
        "```diff",
        request.candidate_diff.strip() or "(no textual diff)",
    ]
    if request.business_test_code:
        parts.extend(
            [
                "",
                "## Existing Business Regression Test (must keep passing)",
                "```java",
                request.business_test_code.strip(),
                "```",
            ]
        )
    if request.security_test_code:
        parts.extend(
            [
                "",
                "## Existing Security PoC Test (must keep passing)",
                "```java",
                request.security_test_code.strip(),
                "```",
            ]
        )
    parts.extend(
        [
            "",
            "## CWE Repair Template",
            format_template_for_prompt(request.template),
            "",
            _OUTPUT_CONTRACT,
        ]
    )
    return "\n".join(parts)


def _append_acceptance_tests(parts: list[str], business_test_code: str, security_test_code: str) -> None:
    if not business_test_code and not security_test_code:
        return
    parts.append("")
    parts.append("## Existing Acceptance Tests (must pass; NEVER modify or weaken these tests)")
    if business_test_code:
        parts.extend(["### Business regression test", "```java", business_test_code.strip(), "```"])
    if security_test_code:
        parts.extend(["### Security PoC attack test", "```java", security_test_code.strip(), "```"])


def build_review_fix_prompt(
    sample: VulnSample,
    alert: VulnAlert,
    template: RuleTemplate | None,
    original_source: str,
    candidate_source: str,
    verified_issues: list[ReviewFinding],
    business_test_code: str = "",
    security_test_code: str = "",
) -> str:
    """构造统一修复 Prompt：一次性吸收全部已通过验证的审查问题。"""
    parts = [
        f"Your previous repair for `{sample.sample_id}` passed the automated gates, "
        "but independent review produced executable evidence of remaining issues.",
        "",
        "## Verified Issues (fix ALL of them in one unified patch)",
    ]
    for index, issue in enumerate(verified_issues, start=1):
        parts.extend(
            [
                f"### Issue {index}: {issue.summary}",
                f"- Source agent: `{issue.source_agent}`",
                f"- Severity: `{issue.severity}`",
                f"- Location: `{issue.file_path}:{issue.line}`",
                f"- Evidence: {issue.evidence or '(see verifier result)'}",
                f"- Reproduction: {issue.reproduction or '(see verifier result)'}",
                f"- Verifier result: {issue.verdict_reason}",
                f"- Suggested fix: {issue.suggested_fix or '(choose a secure fix)'}",
            ]
        )
    parts.extend(
        [
            "",
            "## CWE Repair Template",
            format_template_for_prompt(template),
            "",
            "## Current Candidate (passed automated gates but failed review verification)",
            "```java",
            candidate_source.strip(),
            "```",
            "",
            "## Original Vulnerable Baseline (authoritative contract)",
            "```java",
            original_source.strip(),
            "```",
        ]
    )
    _append_acceptance_tests(parts, business_test_code, security_test_code)
    parts.extend(
        [
            "",
            "## Unified Fix Task",
            "- Address every verified issue above while preserving all public/protected method signatures and business behavior.",
            "- Use the recommended secure APIs from the CWE template; do not merely hide strings from scanners.",
            "- Keep all existing acceptance tests passing and do not modify or weaken them.",
            "- Return ONLY the complete corrected Java source file inside one ```java ... ``` block. Do not return NO_ACTION_NEEDED.",
        ]
    )
    return "\n".join(parts)
