"""漏洞修复评测报告：汇总修复成功率、误报识别率、破坏性修复率与采纳率。"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from agent.vuln.models import VulnEvalResult


def _pct(count: int, total: int) -> float:
    return round((count / total) * 100, 2) if total else 0.0


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def build_summary(results: list[VulnEvalResult]) -> dict[str, object]:
    """计算面向 JD 的核心评测指标。"""
    positives = [result for result in results if not result.is_false_positive]
    negatives = [result for result in results if result.is_false_positive]
    positive_count = len(positives)
    negative_count = len(negatives)

    pass_at_1 = sum(1 for result in positives if result.pass_at_1)
    pass_within_k = sum(1 for result in positives if result.pass_within_k)
    false_positive_correct = sum(
        1
        for result in negatives
        if result.pass_within_k and result.actual_action == "no_action_needed"
    )
    destructive = sum(1 for result in positives if result.destructive_patch)
    rescan_cleared = sum(1 for result in positives if result.rescan_cleared)
    adoption = sum(1 for result in results if result.adoption)
    manual_results = [result for result in results if result.adoption_source == "manual"]
    manual_adoption = sum(1 for result in manual_results if result.adoption)
    total_tokens = sum(result.prompt_tokens + result.completion_tokens for result in results)
    total_cost = round(sum(result.cost_usd for result in results), 6)
    avg_duration = round((sum(result.total_duration_ms for result in results) / len(results)) / 1000, 2) if results else 0.0
    avg_attempts = round(sum(result.attempts_used for result in positives) / positive_count, 2) if positive_count else 0.0

    review_findings = [item for result in results for item in result.review_findings]
    reviewer_stats: dict[str, dict[str, int | float]] = {}
    for item in review_findings:
        agent = str(item.get("source_agent") or "unknown")
        bucket = reviewer_stats.setdefault(
            agent, {"proposed": 0, "verified": 0, "advisory": 0, "rejected": 0}
        )
        bucket["proposed"] = int(bucket["proposed"]) + 1
        status = str(item.get("status") or "advisory")
        if status in {"verified", "advisory", "rejected"}:
            bucket[status] = int(bucket[status]) + 1
    for bucket in reviewer_stats.values():
        bucket["precision_pct"] = _pct(int(bucket["verified"]), int(bucket["proposed"]))
    review_verified = sum(1 for item in review_findings if item.get("status") == "verified")
    review_advisory = sum(1 for item in review_findings if item.get("status") == "advisory")
    review_rejected = sum(1 for item in review_findings if item.get("status") == "rejected")
    review_rounds_total = sum(result.review_rounds for result in results)
    needs_human_count = sum(1 for result in results if result.needs_human)
    review_parse_errors = sum(len(result.review_agent_errors) for result in results)

    return {
        "needs_human_count": needs_human_count,
        "review_rounds_total": review_rounds_total,
        "review_total_findings": len(review_findings),
        "review_verified_count": review_verified,
        "review_advisory_count": review_advisory,
        "review_rejected_count": review_rejected,
        "review_verified_rate_pct": _pct(review_verified, len(review_findings)),
        "review_parse_error_count": review_parse_errors,
        "reviewer_stats": reviewer_stats,
        "total_samples": len(results),
        "positive_samples": positive_count,
        "negative_samples": negative_count,
        "repair_pass_at_1_count": pass_at_1,
        "repair_pass_at_1_rate_pct": _pct(pass_at_1, positive_count),
        "repair_pass_within_k_count": pass_within_k,
        "repair_pass_within_k_rate_pct": _pct(pass_within_k, positive_count),
        "false_positive_identification_count": false_positive_correct,
        "false_positive_identification_rate_pct": _pct(false_positive_correct, negative_count),
        "destructive_fix_count": destructive,
        "destructive_fix_rate_pct": _pct(destructive, positive_count),
        "rescan_cleared_count": rescan_cleared,
        "rescan_clear_rate_pct": _pct(rescan_cleared, positive_count),
        "adoption_count": adoption,
        "adoption_rate_pct": _pct(adoption, len(results)),
        "manual_reviewed_count": len(manual_results),
        "manual_adoption_count": manual_adoption,
        "manual_adoption_rate_pct": _pct(manual_adoption, len(manual_results)),
        "avg_attempts_per_positive": avg_attempts,
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost,
        "avg_duration_per_sample_s": avg_duration,
    }


def write_vuln_reports(
    output_dir: Path,
    results: list[VulnEvalResult],
    model_name: str,
    use_mock: bool,
    report_stem: str = "vuln_eval_report",
) -> tuple[Path, Path]:
    """生成评测 JSON 与 Markdown 报告；report_stem 用于区分消融实验批次。"""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{report_stem}.json"
    md_path = output_dir / f"{report_stem}.md"
    summary = build_summary(results)

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": "mock-llm" if use_mock else model_name,
        "summary": summary,
        "results": [result.to_dict() for result in results],
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        "# Vulnerability Repair Agent Evaluation Report",
        "",
        f"- **Generated At (UTC)**: `{payload['generated_at']}`",
        f"- **LLM Backend**: `{payload['model']}`",
        f"- **Samples**: `{summary['total_samples']}` (positive `{summary['positive_samples']}` / false-positive `{summary['negative_samples']}`)",
        f"- **Repair Pass@1**: `{summary['repair_pass_at_1_count']}/{summary['positive_samples']}` (`{summary['repair_pass_at_1_rate_pct']}%`)",
        f"- **Repair Pass@K**: `{summary['repair_pass_within_k_count']}/{summary['positive_samples']}` (`{summary['repair_pass_within_k_rate_pct']}%`)",
        f"- **False-Positive Identification**: `{summary['false_positive_identification_count']}/{summary['negative_samples']}` (`{summary['false_positive_identification_rate_pct']}%`)",
        f"- **Destructive Fix Rate**: `{summary['destructive_fix_rate_pct']}%`",
        f"- **Rescan Clear Rate**: `{summary['rescan_clear_rate_pct']}%`",
        f"- **Adoption Rate**: `{summary['adoption_rate_pct']}%`",
        f"- **Manual Reviews / Adoptions**: `{summary['manual_reviewed_count']}` / `{summary['manual_adoption_count']}` (`{summary['manual_adoption_rate_pct']}%`)",
        f"- **Avg Attempts / Positive**: `{summary['avg_attempts_per_positive']}`",
        f"- **Total Tokens / Cost**: `{summary['total_tokens']}` tokens (`${summary['total_cost_usd']:.6f}`)",
        f"- **Avg Time / Sample**: `{summary['avg_duration_per_sample_s']}s`",
    ]
    has_review = bool(summary["review_rounds_total"])
    review_findings = [item for result in results for item in result.review_findings]
    if has_review:
        lines.extend(
            [
                f"- **Multi-Agent Review Rounds**: `{summary['review_rounds_total']}`",
                f"- **Review Findings (Verified / Advisory / Rejected)**: "
                f"`{summary['review_verified_count']}` / `{summary['review_advisory_count']}` / `{summary['review_rejected_count']}`",
                f"- **Needs Human Review**: `{summary['needs_human_count']}`",
            ]
        )
    lines.extend(
        [
            "",
            "## Per-Sample Summary",
            "",
            "| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |"
            + (" Review Rounds | Verified Issues |" if has_review else ""),
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |"
            + (" :---: | :---: |" if has_review else ""),
        ]
    )

    for result in results:
        sample_type = "false-positive" if result.is_false_positive else "vulnerability"
        business = "N/A" if result.business_test_passed is None else ("PASS" if result.business_test_passed else "FAIL")
        poc = "N/A" if result.poc_test_passed is None else ("PASS" if result.poc_test_passed else "FAIL")
        rescan = "N/A" if result.rescan_cleared is None else ("CLEAR" if result.rescan_cleared else "FOUND")
        row = (
            f"| `{result.sample_id}` | `{result.cwe}` | `{result.severity}` | {sample_type} | "
            f"{'PASS' if result.pass_at_1 else 'FAIL'} | {'PASS' if result.pass_within_k else 'FAIL'} | "
            f"{result.attempts_used}/{result.max_retries} | `{result.final_stage.value}` | {business} | {poc} | "
            f"{rescan} | {'YES' if result.destructive_patch else 'NO'} | {result.diff_lines} |"
        )
        if has_review:
            row += f" {result.review_rounds} | {result.review_verified_count} |"
        lines.append(row)

    if has_review:
        lines.extend(
            [
                "",
                "## Multi-Agent Review",
                "",
                f"- **Review Findings**: `{summary['review_total_findings']}` total, "
                f"`{summary['review_verified_count']}` verified, "
                f"`{summary['review_advisory_count']}` advisory, "
                f"`{summary['review_rejected_count']}` rejected, "
                f"`{summary['review_parse_error_count']}` agent error(s)",
                f"- **Needs Human Review**: `{summary['needs_human_count']}` sample(s) exhausted the repair budget with verified issues",
                "",
                "### Reviewer Precision",
                "",
                "| Reviewer | Proposed | Verified | Advisory | Rejected | Precision |",
                "| :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for agent, bucket in sorted(summary["reviewer_stats"].items()):
            lines.append(
                f"| `{agent}` | {bucket['proposed']} | {bucket['verified']} | {bucket['advisory']} | "
                f"{bucket['rejected']} | {bucket['precision_pct']}% |"
            )
        if review_findings:
            lines.extend(
                [
                    "",
                    "### Review Findings",
                    "",
                    "| Sample | Round | Reviewer | Status | Kind | Summary | Verdict |",
                    "| :--- | :---: | :--- | :---: | :--- | :--- | :--- |",
                ]
            )
            for result in results:
                for item in result.review_findings:
                    lines.append(
                        f"| `{result.sample_id}` | {item.get('round', 0)} | `{item.get('source_agent', '')}` | "
                        f"`{item.get('status', '')}` | `{item.get('verification_kind', '')}` | "
                        f"{_md_cell(str(item.get('summary', '')))} | {_md_cell(str(item.get('verdict_reason', '')))} |"
                    )

    lines.extend(["", "## Repair Traces", ""])
    for result in results:
        lines.append(f"### `{result.sample_id}` — {result.title}")
        if result.root_cause:
            lines.append(f"- **Root Cause**: {result.root_cause}")
        if result.poc_generated:
            lines.append(
                f"- **Generated PoC**: `{result.generated_poc_fqcn}` "
                f"(valid on vulnerable baseline: {result.poc_valid_on_vulnerable}, "
                f"attempts: {result.poc_generation_attempts})"
            )
        for trace in result.traces:
            status = "PASSED" if trace.passed else f"FAILED at `{trace.stage_reached.value}`"
            lines.append(
                f"- **Attempt {trace.attempt}**: {status}, action=`{trace.action}` "
                f"({trace.duration_ms} ms, {trace.prompt_tokens + trace.completion_tokens} tokens, diff {trace.diff_lines} lines)"
            )
            for issue in trace.guard_issues:
                lines.append(f"  - Patch Guard: {issue}")
            for error in trace.compile_errors:
                lines.append(f"  - Compile Error (L{error.line}): {error.message}")
            for failure in trace.business_failures:
                lines.append(f"  - Business Failure (`{failure.test_method}`): {failure.message}")
            for finding in trace.rescan_findings:
                lines.append(f"  - Rescan Finding (L{finding.line}): {finding.message}")
            for failure in trace.poc_failures:
                lines.append(f"  - PoC Failure (`{failure.test_method}`): {failure.message}")
            for error in trace.review_agent_errors:
                lines.append(f"  - Review Agent Error: {error}")
            if trace.needs_human:
                lines.append("  - Needs Human Review: repair budget exhausted with verified review issues")
            for issue in trace.review_findings:
                reason = str(issue.get("verdict_reason", "")).replace("\n", " ")
                lines.append(
                    f"  - Review [{issue.get('status', '')}] `{issue.get('source_agent', '')}`: "
                    f"{issue.get('summary', '')} — {reason}"
                )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path


def print_vuln_summary(
    results: list[VulnEvalResult],
    json_path: Path,
    md_path: Path,
) -> None:
    """在终端打印漏洞修复评测摘要。"""
    summary = build_summary(results)
    print("\n=== Vulnerability Repair Agent Summary ===")
    print(
        f"Repair Pass@1: {summary['repair_pass_at_1_count']}/{summary['positive_samples']} "
        f"({summary['repair_pass_at_1_rate_pct']}%)"
    )
    print(
        f"Repair Pass@K: {summary['repair_pass_within_k_count']}/{summary['positive_samples']} "
        f"({summary['repair_pass_within_k_rate_pct']}%)"
    )
    print(
        f"False-Positive Identification: {summary['false_positive_identification_count']}/{summary['negative_samples']} "
        f"({summary['false_positive_identification_rate_pct']}%)"
    )
    print(f"Destructive Fix Rate: {summary['destructive_fix_rate_pct']}%")
    print(f"Rescan Clear Rate: {summary['rescan_clear_rate_pct']}%")
    print(
        f"Adoption Rate: {summary['adoption_rate_pct']}% "
        f"(manual {summary['manual_adoption_count']}/{summary['manual_reviewed_count']})"
    )
    if summary["review_rounds_total"]:
        print(
            f"Multi-Agent Review: rounds={summary['review_rounds_total']}, "
            f"findings={summary['review_total_findings']} "
            f"(verified={summary['review_verified_count']}, "
            f"advisory={summary['review_advisory_count']}, "
            f"rejected={summary['review_rejected_count']}), "
            f"needs_human={summary['needs_human_count']}"
        )
        for agent, bucket in sorted(summary["reviewer_stats"].items()):
            print(
                f"  - reviewer `{agent}`: proposed={bucket['proposed']}, "
                f"verified={bucket['verified']}, rejected={bucket['rejected']}, "
                f"precision={bucket['precision_pct']}%"
            )
    for result in results:
        print(
            f"  - {result.sample_id} [{result.cwe}/{result.severity}]: stage={result.final_stage.value}, "
            f"attempts={result.attempts_used}, pass={result.pass_within_k}, diff={result.diff_lines}"
        )
    print(f"Reports written to:\n  - {json_path}\n  - {md_path}")
