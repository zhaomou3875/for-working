"""`--mode vuln` 的命令行执行器。"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from agent.config import AgentConfig
from agent.vuln.alert_parser import DEFAULT_DATASET_PATH
from agent.vuln.dashboard import write_dashboard
from agent.vuln.orchestrator import VulnRepairOrchestrator
from agent.vuln.reporter import print_vuln_summary, write_vuln_reports
from agent.vuln.review import apply_reviews, load_reviews
from agent.vuln.rule_templates import DEFAULT_TEMPLATES_PATH
from agent.vuln.semgrep_scanner import SemgrepUnavailableError


def run_vuln_mode(args: argparse.Namespace) -> int:
    if getattr(args, "sast_report", None):
        from agent.vuln.sarif_parser import parse_sarif

        alerts = parse_sarif(Path(args.sast_report).resolve(), project_dir=args.project.resolve())
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / "sarif_alerts.json"
        output_path.write_text(
            json.dumps([asdict(alert) for alert in alerts], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"Normalized {len(alerts)} SARIF alerts -> {output_path}")
        return 0

    config = AgentConfig.from_env(
        project_dir=args.project.resolve(),
        output_dir=args.output_dir.resolve(),
        max_retries=args.max_retries,
        use_mock=args.mock,
        model=args.model,
        api_base=args.api_base,
    )
    dataset_path = Path(args.dataset).resolve() if args.dataset else DEFAULT_DATASET_PATH
    templates_path = Path(args.templates).resolve() if args.templates else DEFAULT_TEMPLATES_PATH
    try:
        orchestrator = VulnRepairOrchestrator(
            config,
            dataset_path=dataset_path,
            templates_path=templates_path,
            restore_after_run=not args.keep_fixes,
            use_templates=not args.no_templates,
            rescan_engine=getattr(args, "rescan_engine", "builtin"),
            semgrep_config=Path(args.semgrep_config).resolve() if getattr(args, "semgrep_config", None) else None,
            generate_poc=getattr(args, "generate_poc", False),
            multi_agent=getattr(args, "multi_agent", False),
            review_fixtures_dir=Path(args.review_fixtures).resolve() if getattr(args, "review_fixtures", None) else None,
            mock_fixtures_dir=Path(args.mock_fixtures).resolve() if getattr(args, "mock_fixtures", None) else None,
        )
    except SemgrepUnavailableError as exc:
        print(f"ERROR: {exc}")
        return 2
    results = orchestrator.run(sample_filter=args.sample)
    reviews = load_reviews(Path(args.review_file).resolve() if args.review_file else None)
    apply_reviews(results, reviews)
    label = args.run_label.strip() if args.run_label else ""
    report_stem = f"vuln_eval_report_{label}" if label else "vuln_eval_report"
    dashboard_stem = f"dashboard_{label}" if label else "dashboard"
    json_path, md_path = write_vuln_reports(
        output_dir=config.output_dir,
        results=results,
        model_name=config.model,
        use_mock=config.use_mock,
        report_stem=report_stem,
    )
    dashboard_path = write_dashboard(
        output_dir=config.output_dir,
        results=results,
        model_name=config.model,
        use_mock=config.use_mock,
        dashboard_stem=dashboard_stem,
    )
    print_vuln_summary(results, json_path, md_path)
    print(f"  - {dashboard_path}")
    return 0 if all(result.pass_within_k for result in results) else 1
