"""`--mode vuln` 的命令行执行器。"""

from __future__ import annotations

import argparse
from pathlib import Path

from agent.config import AgentConfig
from agent.vuln.alert_parser import DEFAULT_DATASET_PATH
from agent.vuln.dashboard import write_dashboard
from agent.vuln.orchestrator import VulnRepairOrchestrator
from agent.vuln.reporter import print_vuln_summary, write_vuln_reports
from agent.vuln.rule_templates import DEFAULT_TEMPLATES_PATH


def run_vuln_mode(args: argparse.Namespace) -> int:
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
    orchestrator = VulnRepairOrchestrator(
        config,
        dataset_path=dataset_path,
        templates_path=templates_path,
        restore_after_run=not args.keep_fixes,
        use_templates=not args.no_templates,
    )
    results = orchestrator.run(sample_filter=args.sample)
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
