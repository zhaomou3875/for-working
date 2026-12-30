"""M2 困难样本对比基准：单 Agent 四门禁 vs 多 Agent 审查+确定性验证+统一修复。

对每个困难样本分别运行：
1. single_agent：候选补丁通过四重门禁即接受；
2. multi_agent：四重门禁通过后，并行审查 Agent 提出可执行复现测试，Verifier 在候选补丁上运行，
   只有 verified 发现才触发统一修复，再重新走完四重门禁与下一轮审查。

每次运行结束后，用修复循环不可见的隐藏 PoC 测试对最终补丁做独立验收。
"""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.adapters import LanguageAdapter, create_adapter
from agent.config import AgentConfig
from agent.vuln.alert_parser import load_samples
from agent.vuln.orchestrator import DEFAULT_BASELINE_DIR, DEFAULT_PYTHON_BASELINE_DIR, VulnRepairOrchestrator
from agent.vuln.reporter import build_summary
from agent.vuln.semgrep_scanner import SemgrepUnavailableError

DEFAULT_HARD_DATASET = Path(__file__).resolve().parent / "data" / "m2_hard_cases.json"
DEFAULT_HARD_MOCK_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mock_hard_cases"
DEFAULT_HARD_REVIEW_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "reviews_hard_cases"
DEFAULT_HIDDEN_TESTS_DIR = Path(__file__).resolve().parent / "fixtures" / "hidden_tests"


def _hidden_test_mapping(dataset_path: Path) -> dict[str, str]:
    payload = json.loads(dataset_path.read_text(encoding="utf-8"))
    return {
        item["sample_id"]: str(item.get("hidden_test", "")).strip()
        for item in payload.get("samples", [])
    }


def _restore_sources(samples, project_dir: Path, baseline_dir: Path) -> None:
    for sample in samples:
        fixture = baseline_dir / sample.source_file
        target = project_dir / sample.source_file
        if fixture.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixture, target)


def _cleanup_hidden_test(adapter: LanguageAdapter, fqcn: str, source_path: Path) -> None:
    try:
        source_path.unlink(missing_ok=True)
    except OSError:
        pass
    if adapter.poc_profile.file_extension != ".java":
        return
    parts = fqcn.split(".")
    class_dir = adapter.project_dir / "target" / "test-classes" / Path(*parts[:-1])
    if class_dir.exists():
        for class_file in class_dir.glob(f"{parts[-1]}*.class"):
            try:
                class_file.unlink()
            except OSError:
                pass


def _evaluate_hidden_test(
    adapter: LanguageAdapter,
    sample,
    fqcn: str,
    hidden_tests_dir: Path,
) -> dict[str, Any] | None:
    if not fqcn:
        return None
    source = hidden_tests_dir / f"{fqcn.split('.')[-1]}{adapter.poc_profile.file_extension}"
    if not source.exists():
        raise FileNotFoundError(f"Hidden test source not found: {source}")
    target = adapter.test_source_path(fqcn)
    if target.exists():
        raise RuntimeError(f"Refusing to overwrite existing test file: {target}")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        passed, failures, _, _ = adapter.run_poc(fqcn, sample.fqcn)
        return {
            "fqcn": fqcn,
            "passed": bool(passed),
            "failures": [
                {"test": failure.test_method, "message": failure.message}
                for failure in failures
            ],
        }
    finally:
        _cleanup_hidden_test(adapter, fqcn, target)


def run_mode(mode: str, args: argparse.Namespace) -> dict[str, Any]:
    dataset_path = args.dataset.resolve()
    project_dir = args.project.resolve()
    config = AgentConfig(
        project_dir=project_dir,
        output_dir=args.output_dir.resolve(),
        max_retries=args.max_retries,
        use_mock=True,
    )
    adapter = create_adapter(
        project_dir=project_dir,
        timeout_seconds=config.maven_timeout_seconds,
        rescan_engine=args.rescan_engine,
        semgrep_config=args.semgrep_config.resolve() if args.semgrep_config else None,
    )
    baseline_dir = (
        args.baseline_dir.resolve()
        if getattr(args, "baseline_dir", None)
        else (DEFAULT_BASELINE_DIR if adapter.language == "java" else DEFAULT_PYTHON_BASELINE_DIR)
    )
    orchestrator = VulnRepairOrchestrator(
        config,
        dataset_path=dataset_path,
        baseline_dir=baseline_dir,
        restore_after_run=False,
        rescan_engine=args.rescan_engine,
        semgrep_config=args.semgrep_config.resolve() if args.semgrep_config else None,
        multi_agent=mode == "multi_agent",
        mock_fixtures_dir=args.mock_fixtures.resolve(),
        review_fixtures_dir=args.review_fixtures.resolve(),
        adapter=adapter,
    )
    samples = load_samples(dataset_path=dataset_path, project_dir=project_dir)
    hidden_mapping = _hidden_test_mapping(dataset_path)
    try:
        results = orchestrator.run()
        hidden_outcomes: dict[str, dict[str, Any] | None] = {}
        for sample in samples:
            hidden_outcomes[sample.sample_id] = _evaluate_hidden_test(
                adapter,
                sample,
                hidden_mapping.get(sample.sample_id, ""),
                args.hidden_tests.resolve(),
            )
    finally:
        _restore_sources(samples, project_dir, baseline_dir)

    rows: list[dict[str, Any]] = []
    for result in results:
        outcome = hidden_outcomes.get(result.sample_id)
        hidden_passed = None if outcome is None else bool(outcome["passed"])
        rows.append(
            {
                "sample_id": result.sample_id,
                "cwe": result.cwe,
                "expected_action": result.expected_action,
                "actual_action": result.actual_action,
                "four_gate_passed": result.pass_within_k,
                "pass_at_1": result.pass_at_1,
                "hidden_test_fqcn": None if outcome is None else outcome["fqcn"],
                "hidden_test_passed": hidden_passed,
                "hidden_test_failures": [] if outcome is None else outcome["failures"],
                "verified_repair": bool(result.pass_within_k and hidden_passed),
                "attempts_used": result.attempts_used,
                "final_stage": result.final_stage.value,
                "diff_lines": result.diff_lines,
                "review_rounds": result.review_rounds,
                "review_verified_count": result.review_verified_count,
                "review_advisory_count": result.review_advisory_count,
                "review_rejected_count": result.review_rejected_count,
                "review_findings": result.review_findings,
                "needs_human": result.needs_human,
                "prompt_tokens": result.prompt_tokens,
                "completion_tokens": result.completion_tokens,
                "cost_usd": result.cost_usd,
                "trace_stages": [trace.stage_reached.value for trace in result.traces],
            }
        )

    hidden_total = sum(1 for row in rows if row["hidden_test_passed"] is not None)
    return {
        "mode": mode,
        "language": adapter.language,
        "summary": build_summary(results),
        "four_gate_passed_count": sum(1 for row in rows if row["four_gate_passed"]),
        "hidden_test_total": hidden_total,
        "hidden_test_passed_count": sum(1 for row in rows if row["hidden_test_passed"] is True),
        "verified_repair_count": sum(1 for row in rows if row["verified_repair"]),
        "samples": rows,
    }


def build_comparison(
    single: dict[str, Any],
    multi: dict[str, Any],
    engine: str,
    language: str | None = None,
) -> dict[str, Any]:
    detected = (language or single.get("language") or "java").lower()
    language_label = "Python" if detected == "python" else "Java"
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "llm_backend": "mock-llm",
        "language": language_label,
        "rescan_engine": engine,
        "definition": {
            "four_gate_passed": "compile + business regression + SAST rescan + bundled PoC test",
            "hidden_test_passed": "independent adversarial test not visible to the repair loop, run on the final patch",
            "verified_repair": "four_gate_passed AND hidden_test_passed",
        },
        "single_agent": single,
        "multi_agent": multi,
        "comparison": {
            "four_gate_pass_delta": multi["four_gate_passed_count"] - single["four_gate_passed_count"],
            "hidden_test_pass_delta": multi["hidden_test_passed_count"] - single["hidden_test_passed_count"],
            "verified_repair_delta": multi["verified_repair_count"] - single["verified_repair_count"],
            "extra_tokens": (multi["summary"]["total_tokens"] - single["summary"]["total_tokens"]),
        },
    }


def write_comparison(output_dir: Path, payload: dict[str, Any], label: str = "") -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    language = payload.get("language", "Java")
    prefix = "m2" if language == "Java" else "m3"
    stem = f"{prefix}_single_vs_multi_{label}" if label else f"{prefix}_single_vs_multi"
    json_path = output_dir / f"{stem}.json"
    md_path = output_dir / f"{stem}.md"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    single = payload["single_agent"]
    multi = payload["multi_agent"]
    title = (
        "# M2 Single-Agent vs Multi-Agent Comparison"
        if language == "Java"
        else f"# M3 Single-Agent vs Multi-Agent Comparison ({language})"
    )
    lines = [
        title,
        "",
        f"- **Generated At (UTC)**: `{payload['generated_at']}`",
        f"- **LLM Backend**: `{payload['llm_backend']}`",
        f"- **Rescan Engine**: `{payload['rescan_engine']}`",
        "- **Four-gate pass**: compile + business regression + SAST rescan + bundled PoC test",
        "- **Hidden PoC**: independent adversarial test not visible to the repair loop, run on the final patch",
        "- **Verified repair**: four-gate pass AND hidden PoC pass",
        "",
        "## Mode Comparison",
        "",
        "| Mode | Four-Gate Passed | Hidden PoC Passed | Verified Repair | Avg Attempts | Review Rounds | Review Findings (V/A/R) | Total Tokens | Cost (USD) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mode in (single, multi):
        summary = mode["summary"]
        lines.append(
            f"| `{mode['mode']}` | {mode['four_gate_passed_count']}/{len(mode['samples'])} | "
            f"{mode['hidden_test_passed_count']}/{mode['hidden_test_total']} | "
            f"{mode['verified_repair_count']}/{len(mode['samples'])} | "
            f"{summary['avg_attempts_per_positive']} | {summary['review_rounds_total']} | "
            f"{summary['review_verified_count']}/{summary['review_advisory_count']}/{summary['review_rejected_count']} | "
            f"{summary['total_tokens']} | ${summary['total_cost_usd']:.6f} |"
        )

    lines.extend(
        [
            "",
            "## Per-Sample Detail",
            "",
            "| Mode | Sample | CWE | Four-Gate | Hidden PoC | Verified Repair | Attempts | Review Rounds | V/A/R | Needs Human | Final Stage | Trace Stages |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |",
        ]
    )
    for mode in (single, multi):
        for row in mode["samples"]:
            hidden = "N/A" if row["hidden_test_passed"] is None else ("PASS" if row["hidden_test_passed"] else "FAIL")
            lines.append(
                f"| `{mode['mode']}` | `{row['sample_id']}` | `{row['cwe']}` | "
                f"{'PASS' if row['four_gate_passed'] else 'FAIL'} | {hidden} | "
                f"{'PASS' if row['verified_repair'] else 'FAIL'} | {row['attempts_used']} | "
                f"{row['review_rounds']} | {row['review_verified_count']}/{row['review_advisory_count']}/{row['review_rejected_count']} | "
                f"{'YES' if row['needs_human'] else 'NO'} | `{row['final_stage']}` | "
                f"{' -> '.join(row['trace_stages'])} |"
            )

    lines.extend(["", "## Hidden PoC Failures", ""])
    failures_written = False
    for mode in (single, multi):
        for row in mode["samples"]:
            if row["hidden_test_passed"] is False and row["hidden_test_failures"]:
                failures_written = True
                for failure in row["hidden_test_failures"]:
                    lines.append(
                        f"- `{mode['mode']}` / `{row['sample_id']}` / `{row['hidden_test_fqcn']}`: "
                        f"{failure['test']} — {failure['message']}"
                    )
    if not failures_written:
        lines.append("- None.")

    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "- Single-agent acceptance only checks the four deterministic gates against the bundled tests; "
            "a plausible but incomplete fix can pass all four gates and still fail the hidden PoC.",
            "- Multi-agent adds independent reviewers after the four gates. Their claims are not trusted directly: "
            "the deterministic Verifier runs the reviewer's reproduction test against the candidate patch. "
            "Only a failing reproduction becomes `verified` and triggers one unified fix prompt; unverifiable comments stay `advisory`.",
            "- The claim boundary is the point: reviewers may always say something, but they cannot change the patch unless execution proves the issue.",
        ]
    )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the M2 hard-case benchmark comparing single-agent and multi-agent repair."
    )
    parser.add_argument("--project", type=Path, default=Path("target-java-app"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--dataset", type=Path, default=DEFAULT_HARD_DATASET)
    parser.add_argument("--mock-fixtures", type=Path, default=DEFAULT_HARD_MOCK_FIXTURES)
    parser.add_argument("--review-fixtures", type=Path, default=DEFAULT_HARD_REVIEW_FIXTURES)
    parser.add_argument("--hidden-tests", type=Path, default=DEFAULT_HIDDEN_TESTS_DIR)
    parser.add_argument("--baseline-dir", type=Path, default=None)
    parser.add_argument("--rescan-engine", choices=["builtin", "semgrep"], default="builtin")
    parser.add_argument("--semgrep-config", type=Path, default=None)
    parser.add_argument("--max-retries", type=int, default=3)
    parser.add_argument("--label", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        single = run_mode("single_agent", args)
        multi = run_mode("multi_agent", args)
    except SemgrepUnavailableError as exc:
        print(f"ERROR: {exc}")
        return 2
    payload = build_comparison(single, multi, engine=args.rescan_engine)
    json_path, md_path = write_comparison(args.output_dir.resolve(), payload, label=args.label)
    print("\n=== M2 Single-Agent vs Multi-Agent ===")
    for mode in (single, multi):
        print(
            f"{mode['mode']}: four_gate={mode['four_gate_passed_count']}/{len(mode['samples'])}, "
            f"hidden_poc={mode['hidden_test_passed_count']}/{mode['hidden_test_total']}, "
            f"verified_repair={mode['verified_repair_count']}/{len(mode['samples'])}, "
            f"review_findings={mode['summary']['review_total_findings']} "
            f"(verified={mode['summary']['review_verified_count']}, "
            f"advisory={mode['summary']['review_advisory_count']}, "
            f"rejected={mode['summary']['review_rejected_count']}), "
            f"tokens={mode['summary']['total_tokens']}"
        )
    print(f"Comparison written to:\n  - {json_path}\n  - {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
