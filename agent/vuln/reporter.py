"""漏洞修复评测报告：汇总修复成功率、误报识别率、破坏性修复率与采纳率。"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from agent.vuln.models import VulnEvalResult


def _pct(count: int, total: int) -> float:
    return round((count / total) * 100, 2) if total else 0.0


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

    return {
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
        "",
        "## Per-Sample Summary",
        "",
        "| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for result in results:
        sample_type = "false-positive" if result.is_false_positive else "vulnerability"
        business = "N/A" if result.business_test_passed is None else ("PASS" if result.business_test_passed else "FAIL")
        poc = "N/A" if result.poc_test_passed is None else ("PASS" if result.poc_test_passed else "FAIL")
        rescan = "N/A" if result.rescan_cleared is None else ("CLEAR" if result.rescan_cleared else "FOUND")
        lines.append(
            f"| `{result.sample_id}` | `{result.cwe}` | `{result.severity}` | {sample_type} | "
            f"{'PASS' if result.pass_at_1 else 'FAIL'} | {'PASS' if result.pass_within_k else 'FAIL'} | "
            f"{result.attempts_used}/{result.max_retries} | `{result.final_stage.value}` | {business} | {poc} | "
            f"{rescan} | {'YES' if result.destructive_patch else 'NO'} | {result.diff_lines} |"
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
    for result in results:
        print(
            f"  - {result.sample_id} [{result.cwe}/{result.severity}]: stage={result.final_stage.value}, "
            f"attempts={result.attempts_used}, pass={result.pass_within_k}, diff={result.diff_lines}"
        )
    print(f"Reports written to:\n  - {json_path}\n  - {md_path}")
