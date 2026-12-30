"""命令行入口模块：支持 `python -m agent.cli` 一键启动闭环验证与评测。"""

from __future__ import annotations

import argparse
from pathlib import Path

from agent.config import AgentConfig
from agent.orchestrator import VerificationOrchestrator
from agent.reporter import print_console_summary, write_reports


def build_parser() -> argparse.ArgumentParser:
    """定义支持的 CLI 参数，兼顾本地 Mock 演示与真实模型批量对比。"""
    parser = argparse.ArgumentParser(
        description="Deterministic Closed-Loop Java Unit Test Verification Agent"
    )
    parser.add_argument(
        "--project",
        type=Path,
        default=Path("target-java-app"),
        help="Path to the target project (Maven Java default: target-java-app; Python/pytest: target-python-app)",
    )
    parser.add_argument(
        "--class",
        dest="class_filter",
        default=None,
        help="Optional class name or FQCN to target (e.g. OrderPricingService)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Max closed-loop generation/repair attempts per class (default: 3)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory for JSON & Markdown evaluation reports (default: reports)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use deterministic built-in MockLLMClient to demonstrate compile/fake-pass/assertion repair",
    )
    parser.add_argument(
        "--no-mutation",
        action="store_true",
        help="Disable lightweight mutation verification (faster, skips weak-test check)",
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=6,
        help="Maximum source mutants tested per class (default: 6)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="OpenAI-compatible model name (overrides LLM_MODEL env var)",
    )
    parser.add_argument(
        "--base-url",
        dest="api_base",
        default=None,
        help="OpenAI-compatible base URL (overrides OPENAI_BASE_URL env var)",
    )
    parser.add_argument(
        "--mode",
        choices=["test", "vuln"],
        default="test",
        help="Pipeline mode: `test` for unit-test generation, `vuln` for vulnerability repair (default: test)",
    )
    parser.add_argument(
        "--sample",
        default=None,
        help="Vulnerability mode only: run a single sample id (e.g. SQLI-01)",
    )
    parser.add_argument(
        "--dataset",
        default=None,
        help="Vulnerability mode only: path to the sample manifest JSON",
    )
    parser.add_argument(
        "--templates",
        default=None,
        help="Vulnerability mode only: path to the CWE repair template library",
    )
    parser.add_argument(
        "--keep-fixes",
        action="store_true",
        help="Vulnerability mode only: keep repaired sources on disk instead of restoring the vulnerable baseline",
    )
    parser.add_argument(
        "--no-templates",
        action="store_true",
        help="Vulnerability mode only: disable CWE template retrieval for a bare-prompt ablation run",
    )
    parser.add_argument(
        "--rescan-engine",
        choices=["builtin", "semgrep"],
        default="builtin",
        help="Vulnerability mode only: SAST rescan engine (`builtin` deterministic rules or real `semgrep`)",
    )
    parser.add_argument(
        "--semgrep-config",
        type=Path,
        default=None,
        help="Vulnerability mode only: Semgrep rule config path (default: templates/semgrep_rules.yml)",
    )
    parser.add_argument(
        "--generate-poc",
        action="store_true",
        help="Vulnerability mode only: generate a framework-appropriate PoC (JUnit 5 or pytest) with the LLM and validate it fails on the vulnerable baseline",
    )
    parser.add_argument(
        "--run-label",
        default=None,
        help="Vulnerability mode only: suffix for report/dashboard filenames (e.g. baseline)",
    )
    parser.add_argument(
        "--review-file",
        type=Path,
        default=None,
        help="Vulnerability mode only: JSON file with human adoption decisions",
    )
    parser.add_argument(
        "--multi-agent",
        action="store_true",
        help="Vulnerability mode only: enable parallel review agents and deterministic finding verification after the four gates",
    )
    parser.add_argument(
        "--review-fixtures",
        type=Path,
        default=None,
        help="Vulnerability mode only: directory with offline reviewer finding fixtures (used with --mock --multi-agent)",
    )
    parser.add_argument(
        "--mock-fixtures",
        type=Path,
        default=None,
        help="Vulnerability mode only: override the candidate patch fixture directory for --mock",
    )
    parser.add_argument(
        "--sast-report",
        type=Path,
        default=None,
        help="Vulnerability mode only: normalize a SARIF 2.1.0 report instead of running the benchmark",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.mode == "vuln":
        from agent.vuln.cli_runner import run_vuln_mode

        return run_vuln_mode(args)

    config = AgentConfig.from_env(
        project_dir=args.project.resolve(),
        output_dir=args.output_dir.resolve(),
        max_retries=args.max_retries,
        use_mock=args.mock,
        enable_mutation_check=not args.no_mutation,
        max_mutants_per_class=args.max_mutants,
        model=args.model,
        api_base=args.api_base,
    )

    orchestrator = VerificationOrchestrator(config)
    results, baseline_cov, final_cov = orchestrator.run(class_filter=args.class_filter)
    json_path, md_path = write_reports(
        output_dir=config.output_dir,
        results=results,
        baseline_project_cov=baseline_cov,
        final_project_cov=final_cov,
        model_name=config.model,
        use_mock=config.use_mock,
    )
    print_console_summary(results, baseline_cov, final_cov, json_path, md_path)
    # 全部类在 K 轮内验证通过返回 0，否则返回 1（可直接作为 CI 门禁）
    return 0 if all(r.pass_within_k for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
