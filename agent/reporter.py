"""评估报告生成模块：汇总 Pass@1、Pass@K、Spring 分层角色、覆盖率变化、变异得分与每轮追踪日志。"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from agent.models import CoverageStats, FileEvalResult


def write_reports(
    output_dir: Path,
    results: list[FileEvalResult],
    baseline_project_cov: CoverageStats,
    final_project_cov: CoverageStats,
    model_name: str,
    use_mock: bool,
) -> tuple[Path, Path]:
    """同时生成机器可读的 eval_report.json 与方便展示的 eval_report.md。"""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "eval_report.json"
    md_path = output_dir / "eval_report.md"

    total = len(results)
    pass_1_count = sum(1 for r in results if r.pass_at_1)
    pass_k_count = sum(1 for r in results if r.pass_within_k)
    pass_1_rate = round((pass_1_count / total) * 100, 2) if total else 0.0
    pass_k_rate = round((pass_k_count / total) * 100, 2) if total else 0.0

    mut_scores = [r.mutation_score for r in results if r.mutation_score is not None]
    avg_mutation = round(sum(mut_scores) / len(mut_scores), 2) if mut_scores else None
    total_tokens = sum(r.total_prompt_tokens + r.total_completion_tokens for r in results)
    total_cost = round(sum(r.total_cost_usd for r in results), 6)
    avg_duration_s = round((sum(r.total_duration_ms for r in results) / total) / 1000, 2) if total else 0.0

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": "mock-llm" if use_mock else model_name,
        "summary": {
            "total_classes": total,
            "pass_at_1_count": pass_1_count,
            "pass_at_1_rate_pct": pass_1_rate,
            "pass_within_k_count": pass_k_count,
            "pass_within_k_rate_pct": pass_k_rate,
            "avg_mutation_score_pct": avg_mutation,
            "baseline_project_coverage": asdict(baseline_project_cov),
            "final_project_coverage": asdict(final_project_cov),
            "baseline_line_rate_pct": baseline_project_cov.line_rate,
            "final_line_rate_pct": final_project_cov.line_rate,
            "baseline_branch_rate_pct": baseline_project_cov.branch_rate,
            "final_branch_rate_pct": final_project_cov.branch_rate,
            "total_tokens": total_tokens,
            "total_cost_usd": total_cost,
            "avg_duration_per_class_s": avg_duration_s,
        },
        "results": [r.to_dict() for r in results],
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    md_lines = [
        "# Java & Spring Boot Verification Agent Evaluation Report",
        "",
        f"- **Generated At (UTC)**: `{payload['generated_at']}`",
        f"- **LLM Backend**: `{payload['model']}`",
        f"- **Pass@1**: `{pass_1_count}/{total}` (`{pass_1_rate}%`)",
        f"- **Pass@K (Closed-Loop Repair)**: `{pass_k_count}/{total}` (`{pass_k_rate}%`)",
        f"- **Project Line Coverage**: `{baseline_project_cov.line_rate}%` -> `{final_project_cov.line_rate}%`",
        f"- **Project Branch Coverage**: `{baseline_project_cov.branch_rate}%` -> `{final_project_cov.branch_rate}%`",
        f"- **Avg Mutation Score**: `{avg_mutation}%`" if avg_mutation is not None else "- **Avg Mutation Score**: `N/A`",
        f"- **Avg Time / Class**: `{avg_duration_s}s`",
        f"- **Total Tokens / Cost**: `{total_tokens}` tokens (`${total_cost:.6f}`)",
        "",
        "## Per-Class Summary",
        "",
        "| Class | Role | Pass@1 | Pass@K | Attempts | Line Cov (Base -> Final) | Branch Cov (Base -> Final) | Mutation Score | Tokens | Time (s) |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in results:
        mut_str = f"{r.mutation_score}%" if r.mutation_score is not None else "N/A"
        tokens = r.total_prompt_tokens + r.total_completion_tokens
        sec = round(r.total_duration_ms / 1000, 2)
        md_lines.append(
            f"| `{r.class_name}` | `{r.spring_role}` | {'PASS' if r.pass_at_1 else 'FAIL'} | "
            f"{'PASS' if r.pass_within_k else 'FAIL'} | {r.attempts_used}/{r.max_retries} | "
            f"{r.baseline_coverage.line_rate}% -> {r.final_coverage.line_rate}% | "
            f"{r.baseline_coverage.branch_rate}% -> {r.final_coverage.branch_rate}% | "
            f"{mut_str} | {tokens} | {sec}s |"
        )

    md_lines.extend(["", "## Verification Traces", ""])
    for r in results:
        md_lines.append(f"### `{r.fqcn}` (`{r.spring_role}` -> `{r.final_stage.value}`)")
        for t in r.traces:
            status = "PASSED" if t.passed else f"FAILED at `{t.stage_reached.value}`"
            md_lines.append(
                f"- **Attempt {t.attempt}**: {status} ({t.duration_ms} ms, "
                f"{t.prompt_tokens + t.completion_tokens} tokens)"
            )
            for issue in t.static_issues:
                md_lines.append(f"  - Static Issue: {issue}")
            for ce in t.compile_errors:
                md_lines.append(f"  - Compile Error (L{ce.line}): {ce.message}")
            for tf in t.test_failures:
                md_lines.append(f"  - Test Failure (`{tf.test_method}`): {tf.message}")
            if t.mutation_result and t.mutation_result.total_mutants > 0:
                md_lines.append(
                    f"  - Mutation: {t.mutation_result.killed_mutants}/{t.mutation_result.total_mutants} killed "
                    f"({t.mutation_result.mutation_score}%)"
                )
            if t.raw_error:
                md_lines.append(f"  - Error: {t.raw_error}")
        md_lines.append("")

    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return json_path, md_path


def print_console_summary(
    results: list[FileEvalResult],
    baseline_project_cov: CoverageStats,
    final_project_cov: CoverageStats,
    json_path: Path,
    md_path: Path,
) -> None:
    """在命令行终端输出精简版运行摘要。"""
    total = len(results)
    p1 = sum(1 for r in results if r.pass_at_1)
    pk = sum(1 for r in results if r.pass_within_k)
    print("\n=== Java & Spring Boot Verification Agent Summary ===")
    print(f"Pass@1: {p1}/{total} ({round(p1 / total * 100, 1) if total else 0}%)")
    print(f"Pass@K: {pk}/{total} ({round(pk / total * 100, 1) if total else 0}%)")
    print(f"Line Coverage:   {baseline_project_cov.line_rate}% -> {final_project_cov.line_rate}%")
    print(f"Branch Coverage: {baseline_project_cov.branch_rate}% -> {final_project_cov.branch_rate}%")
    for r in results:
        mut = f"{r.mutation_score}%" if r.mutation_score is not None else "N/A"
        print(
            f"  - {r.class_name} [{r.spring_role}]: stage={r.final_stage.value}, "
            f"attempts={r.attempts_used}, line={r.final_coverage.line_rate}%, "
            f"branch={r.final_coverage.branch_rate}%, mutation={mut}"
        )
    print(f"Reports written to:\n  - {json_path}\n  - {md_path}")
