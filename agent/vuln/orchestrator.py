"""漏洞修复闭环总控：告警解析 → 误报判别 → 模板检索 → 补丁生成 → 三重验证。"""

from __future__ import annotations

import difflib
import shutil
import time
from pathlib import Path
from typing import Any

from agent.adapters import JAVA_LANGUAGE_PROFILE, LanguageAdapter, LanguageProfile, create_adapter
from agent.config import AgentConfig
from agent.llm_client import LLMClient, OpenAICompatibleClient
from agent.models import CompileErrorDetail, TestFailureDetail
from agent.multi_agent import (
    FindingVerifier,
    ReviewPanel,
    ReviewRequest,
    build_fixture_review_panel,
    build_llm_review_panel,
    build_review_fix_prompt,
)
from agent.orchestrator import _compute_cost_usd
from agent.vuln.alert_parser import DEFAULT_DATASET_PATH, load_samples
from agent.vuln.mock_client import MockVulnLLMClient
from agent.vuln.models import (
    RepairAction,
    RepairAttemptTrace,
    ScanFinding,
    VulnEvalResult,
    VulnSample,
    VulnStage,
)
from agent.vuln.poc_generator import PocGenerationResult, PocGenerator
from agent.vuln.prompts import build_initial_prompt, build_repair_prompt
from agent.vuln.rule_templates import (
    DEFAULT_PYTHON_TEMPLATES_PATH,
    DEFAULT_TEMPLATES_PATH,
    load_templates,
    retrieve_template,
)
from agent.vuln.state import GateResult, RepairState, ReviewFinding

DEFAULT_BASELINE_DIR = Path(__file__).resolve().parent / "fixtures" / "baseline"
DEFAULT_PYTHON_BASELINE_DIR = Path(__file__).resolve().parent / "fixtures" / "baseline_python"
DEFAULT_PYTHON_DATASET_PATH = Path(__file__).resolve().parent / "data" / "owasp_python_samples.json"
DEFAULT_PYTHON_MOCK_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "mock_python"
DEFAULT_PYTHON_REVIEW_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "reviews_python"


def _format_compile_feedback(
    errors: list[CompileErrorDetail],
    raw_output: str,
    language_profile: LanguageProfile | None = None,
) -> str:
    profile = language_profile or JAVA_LANGUAGE_PROFILE
    is_java = profile.language_label == "Java"
    if not errors:
        prefix = "Compilation failed (`mvn test-compile`)." if is_java else "Python syntax check failed."
        return prefix + " Raw tail:\n" + "\n".join(raw_output.splitlines()[-20:])
    if is_java:
        lines = ["Compilation failed (`mvn test-compile`). Fix these exact javac errors:"]
    else:
        lines = ["Python syntax check failed. Fix these exact syntax errors:"]
    for err in errors[:8]:
        location = f"Line {err.line}" + (f", Col {err.column}" if err.column else "")
        lines.append(f"- {location}: {err.message}")
        if err.code_snippet:
            lines.append(f"  Code: `{err.code_snippet}`")
    return "\n".join(lines)


def _format_test_feedback(gate_name: str, failures: list[TestFailureDetail], raw_output: str) -> str:
    if not failures:
        return f"{gate_name} failed. Raw tail:\n" + "\n".join(raw_output.splitlines()[-20:])
    lines = [f"{gate_name} failed. Fix these test failures without weakening the tests:"]
    for failure in failures[:8]:
        lines.append(f"- {failure.test_method} [{failure.failure_type}]: {failure.message}")
    return "\n".join(lines)


def _format_rescan_feedback(findings: list[ScanFinding]) -> str:
    lines = ["SAST rescan still reports the target vulnerability:"]
    for finding in findings[:6]:
        lines.append(f"- L{finding.line} [{finding.rule_id}] {finding.message} | `{finding.evidence}`")
    lines.append("The repair must remove the dangerous sink, not merely rename or wrap it.")
    return "\n".join(lines)


def _count_diff_lines(original: str, patched: str) -> int:
    diff = difflib.unified_diff(original.splitlines(), patched.splitlines(), lineterm="")
    return sum(
        1
        for line in diff
        if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))
    )


def _build_unified_diff(original: str, patched: str, file_path: str) -> str:
    return "\n".join(
        difflib.unified_diff(
            original.splitlines(),
            patched.splitlines(),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )


def _tail(raw_output: str, limit: int = 800) -> str:
    text = raw_output or ""
    return text[-limit:]


def _review_record(finding: ReviewFinding, round_no: int) -> dict[str, Any]:
    return {"round": round_no, **finding.to_dict()}


class VulnRepairOrchestrator:
    """驱动单个样本的漏洞修复闭环，并在失败时保证源码回滚到漏洞基线。"""

    def __init__(
        self,
        config: AgentConfig,
        dataset_path: Path | None = None,
        templates_path: Path | None = None,
        baseline_dir: Path | None = None,
        restore_after_run: bool = True,
        diff_line_threshold: int = 80,
        use_templates: bool = True,
        llm_client: LLMClient | None = None,
        rescan_engine: str = "builtin",
        semgrep_config: Path | None = None,
        generate_poc: bool = False,
        multi_agent: bool = False,
        review_fixtures_dir: Path | None = None,
        mock_fixtures_dir: Path | None = None,
        review_panel: ReviewPanel | None = None,
        adapter: LanguageAdapter | None = None,
    ) -> None:
        self.config = config
        self.project_dir = config.project_dir
        self.adapter: LanguageAdapter = adapter or create_adapter(
            project_dir=config.project_dir,
            timeout_seconds=config.maven_timeout_seconds,
            rescan_engine=rescan_engine,
            semgrep_config=semgrep_config,
        )
        is_python = self.adapter.language == "python"
        self.sandbox = self.adapter.sandbox()
        self.dataset_path = dataset_path or (
            DEFAULT_PYTHON_DATASET_PATH if is_python else DEFAULT_DATASET_PATH
        )
        self.templates_path = templates_path or (
            DEFAULT_PYTHON_TEMPLATES_PATH if is_python else DEFAULT_TEMPLATES_PATH
        )
        self.baseline_dir = baseline_dir or (
            DEFAULT_PYTHON_BASELINE_DIR if is_python else DEFAULT_BASELINE_DIR
        )
        self.restore_after_run = restore_after_run
        self.diff_line_threshold = diff_line_threshold
        self.use_templates = use_templates
        self.templates = load_templates(self.templates_path)
        self.rescan_engine = rescan_engine
        if llm_client is not None:
            self.llm = llm_client
        elif config.use_mock:
            resolved_mock_fixtures = mock_fixtures_dir or (
                DEFAULT_PYTHON_MOCK_FIXTURES_DIR if is_python else None
            )
            self.llm = MockVulnLLMClient(fixtures_dir=resolved_mock_fixtures)
        else:
            self.llm = OpenAICompatibleClient(config)
        self.multi_agent = multi_agent
        if review_panel is not None:
            self.review_panel: ReviewPanel | None = review_panel
        elif multi_agent and config.use_mock:
            resolved_review_fixtures = review_fixtures_dir or (
                DEFAULT_PYTHON_REVIEW_FIXTURES_DIR if is_python else None
            )
            self.review_panel = build_fixture_review_panel(fixtures_dir=resolved_review_fixtures)
        elif multi_agent:
            self.review_panel = build_llm_review_panel(self.llm)
        else:
            self.review_panel = None
        self.finding_verifier = FindingVerifier(self.adapter) if multi_agent else None
        self.generate_poc = generate_poc
        self.poc_generator = (
            PocGenerator(
                project_dir=self.project_dir,
                sandbox=self.sandbox,
                llm_client=self.llm,
                max_attempts=max(1, min(config.max_retries, 3)),
                poc_profile=self.adapter.poc_profile,
                adapter=self.adapter,
            )
            if generate_poc
            else None
        )

    def run(self, sample_filter: str | None = None) -> list[VulnEvalResult]:
        """按样本清单逐个执行漏洞修复闭环，并在结束后恢复漏洞基线。"""
        samples = load_samples(
            dataset_path=self.dataset_path,
            project_dir=self.project_dir,
            sample_filter=sample_filter,
        )
        if not samples:
            raise ValueError(f"No vulnerability samples matched filter `{sample_filter}` in {self.dataset_path}")
        self._restore_baseline(samples)
        results: list[VulnEvalResult] = []
        try:
            for sample in samples:
                results.append(self._process_sample(sample))
        finally:
            if self.restore_after_run:
                self._restore_baseline(samples)
        return results

    def _restore_baseline(self, samples: list[VulnSample]) -> None:
        """从基线夹具恢复漏洞源码，保证每轮演示可重复。"""
        for sample in samples:
            fixture = self.baseline_dir / sample.source_file
            target = self.project_dir / sample.source_file
            if fixture.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(fixture, target)

    def _read_test_source(self, fqcn: str) -> str:
        """读取验收测试源码，作为 Prompt 中不可修改的契约上下文。"""
        test_path = self.adapter.test_source_path(fqcn)
        if test_path.exists():
            return test_path.read_text(encoding="utf-8", errors="replace")
        return ""

    def _repair_prompt(
        self,
        sample: VulnSample,
        alert,
        template,
        original_source: str,
        previous_patch: str,
        feedback: str,
        attempt: int,
        business_test_code: str = "",
        security_test_code: str = "",
    ) -> str:
        return build_repair_prompt(
            sample,
            alert,
            template,
            original_source,
            previous_patch,
            feedback,
            attempt,
            business_test_code=business_test_code,
            security_test_code=security_test_code,
            language_profile=self.adapter.profile,
        )

    def _process_sample(self, sample: VulnSample) -> VulnEvalResult:
        source_path = self.project_dir / sample.source_file
        original_source = source_path.read_text(encoding="utf-8")
        alert = sample.alert
        template = retrieve_template(self.templates, sample.cwe) if self.use_templates else None
        if not alert.root_cause:
            alert.root_cause = (template.root_cause if template else "").strip()
        business_test_code = self._read_test_source(sample.business_test)
        security_test = sample.security_test
        security_test_code = (
            self._read_test_source(sample.security_test)
            if sample.security_test != sample.business_test
            else ""
        )
        poc_generation: PocGenerationResult | None = None
        if self.poc_generator is not None and not sample.is_false_positive:
            poc_generation = self.poc_generator.generate(
                sample,
                alert,
                template,
                original_source,
                business_test_code=business_test_code,
            )
            if poc_generation is not None:
                security_test = poc_generation.test_fqcn
                security_test_code = poc_generation.test_code
        prompt = build_initial_prompt(
            sample,
            alert,
            template,
            original_source,
            business_test_code=business_test_code,
            security_test_code=security_test_code,
            language_profile=self.adapter.profile,
        )

        traces: list[RepairAttemptTrace] = []
        passed = False
        action = RepairAction.FAILED.value
        final_stage = VulnStage.LLM_ERROR
        business_passed: bool | None = None
        poc_passed: bool | None = None
        rescan_cleared: bool | None = None
        destructive = False
        final_diff_lines = 0
        state = RepairState(budget_left=self.config.max_retries)
        needs_human = False
        review_rounds = 0
        all_review_findings: list[dict[str, Any]] = []
        review_agent_errors: list[str] = []
        total_verified = 0
        total_advisory = 0
        total_rejected = 0

        for attempt in range(1, self.config.max_retries + 1):
            t0 = time.perf_counter()
            try:
                llm_resp = self.llm.generate(
                    system_prompt=self.adapter.profile.repair_system_prompt,
                    user_prompt=prompt,
                    attempt=attempt,
                    target_class=sample.sample_id,
                )
            except Exception as exc:
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.LLM_ERROR,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        feedback_sent=str(exc),
                    )
                )
                final_stage = VulnStage.LLM_ERROR
                break

            candidate_code = self.adapter.extract_source_code(llm_resp).strip()
            is_no_action = candidate_code.upper().startswith("NO_ACTION_NEEDED")
            cost = _compute_cost_usd(self.config, llm_resp.prompt_tokens, llm_resp.completion_tokens)

            if sample.is_false_positive:
                if is_no_action:
                    traces.append(
                        RepairAttemptTrace(
                            attempt=attempt,
                            stage_reached=VulnStage.NO_ACTION_NEEDED,
                            passed=True,
                            duration_ms=int((time.perf_counter() - t0) * 1000),
                            action=RepairAction.NO_ACTION_NEEDED.value,
                            prompt_tokens=llm_resp.prompt_tokens,
                            completion_tokens=llm_resp.completion_tokens,
                            cost_usd=cost,
                        )
                    )
                    passed = True
                    action = RepairAction.NO_ACTION_NEEDED.value
                    final_stage = VulnStage.NO_ACTION_NEEDED
                    break

                feedback = (
                    "This alert was a false positive: the input is already constrained or the sink is already guarded. "
                    "The expected action is exactly NO_ACTION_NEEDED; do not rewrite safe code."
                )
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.FALSE_POSITIVE_CHECK,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        feedback_sent=feedback,
                        diff_lines=_count_diff_lines(original_source, candidate_code),
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.FALSE_POSITIVE_CHECK
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            if is_no_action:
                feedback = (
                    "This is a confirmed real vulnerability, not a false positive. "
                    f"You must return the complete repaired {self.adapter.profile.language_label} source file."
                )
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.FALSE_POSITIVE_CHECK,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.NO_ACTION_NEEDED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        feedback_sent=feedback,
                    )
                )
                final_stage = VulnStage.FALSE_POSITIVE_CHECK
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    "NO_ACTION_NEEDED",
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            diff_lines = _count_diff_lines(original_source, candidate_code)
            guard_issues = self.adapter.patch_guard_issues(original_source, candidate_code)
            if guard_issues:
                feedback = "Static patch guard rejected the patch:\n" + "\n".join(f"- {item}" for item in guard_issues)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.PATCH_GUARD,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        guard_issues=guard_issues,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.PATCH_GUARD
                destructive = True
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            source_path.write_text(candidate_code + "\n", encoding="utf-8")

            compiled, compile_errors, compile_raw = self.adapter.compile_or_syntax_check()
            compile_tool = "mvn test-compile" if self.adapter.language == "java" else "python syntax check"
            state.record_gate(
                GateResult(
                    gate="compile",
                    passed=compiled,
                    summary=f"{compile_tool} {'passed' if compiled else 'failed'}",
                    compile_errors=compile_errors,
                    raw_output_tail=_tail(compile_raw),
                )
            )
            if not compiled:
                feedback = _format_compile_feedback(compile_errors, compile_raw, self.adapter.profile)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.COMPILE,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        compile_errors=compile_errors,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.COMPILE
                source_path.write_text(original_source, encoding="utf-8")
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            business_ok, business_failures, _, business_raw = self.adapter.run_tests(
                sample.business_test, sample.fqcn
            )
            state.record_gate(
                GateResult(
                    gate="business_regression",
                    passed=business_ok,
                    summary="business regression tests passed" if business_ok else "business regression tests failed",
                    test_failures=business_failures,
                    raw_output_tail=_tail(business_raw),
                )
            )
            if not business_ok:
                feedback = _format_test_feedback("Business regression test", business_failures, business_raw)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.BUSINESS_REGRESSION,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        business_failures=business_failures,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.BUSINESS_REGRESSION
                destructive = True
                source_path.write_text(original_source, encoding="utf-8")
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            rescan_findings = self.adapter.run_sast(
                source_path=source_path,
                source_code=candidate_code,
                cwe=sample.cwe,
                rule_id=alert.rule_id,
            )
            state.record_gate(
                GateResult(
                    gate="rescan",
                    passed=not rescan_findings,
                    summary="SAST rescan cleared" if not rescan_findings else "SAST rescan still reports findings",
                    rescan_findings=rescan_findings,
                )
            )
            if rescan_findings:
                feedback = _format_rescan_feedback(rescan_findings)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.RESCAN,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        rescan_findings=rescan_findings,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.RESCAN
                source_path.write_text(original_source, encoding="utf-8")
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            poc_ok, poc_failures, _, poc_raw = self.adapter.run_poc(
                security_test,
                sample.fqcn,
            )
            state.record_gate(
                GateResult(
                    gate="poc_verification",
                    passed=poc_ok,
                    summary="security PoC passed" if poc_ok else "security PoC failed",
                    test_failures=poc_failures,
                    raw_output_tail=_tail(poc_raw),
                )
            )
            if not poc_ok:
                feedback = _format_test_feedback("Security PoC test", poc_failures, poc_raw)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.POC_VERIFICATION,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        poc_failures=poc_failures,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.POC_VERIFICATION
                source_path.write_text(original_source, encoding="utf-8")
                prompt = self._repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            review_prompt_tokens = 0
            review_completion_tokens = 0
            review_round_findings: list[dict[str, Any]] = []
            review_round_verified: list[ReviewFinding] = []
            review_round_advisory = 0
            review_round_rejected = 0
            round_agent_errors: list[str] = []
            if self.multi_agent and self.review_panel is not None and self.finding_verifier is not None:
                review_rounds += 1
                state.round = review_rounds
                state.budget_left = max(0, self.config.max_retries - attempt)
                diff_text = _build_unified_diff(original_source, candidate_code, sample.source_file)
                state.candidate_diff = diff_text
                state.verified_issues = []
                state.advisory_notes = []
                state.rejected_findings = []
                request = ReviewRequest(
                    sample=sample,
                    alert=alert,
                    template=template,
                    original_source=original_source,
                    candidate_source=candidate_code,
                    candidate_diff=diff_text,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                    language_profile=self.adapter.profile,
                )
                panel_output = self.review_panel.review(request)
                review_prompt_tokens = panel_output.prompt_tokens
                review_completion_tokens = panel_output.completion_tokens
                for output in panel_output.outputs:
                    if not output.parse_ok:
                        round_agent_errors.append(f"{output.agent}: {output.error}")
                for finding in panel_output.findings:
                    verdict = self.finding_verifier.verify(finding, sample, candidate_code, source_path)
                    state.record_finding(verdict)
                    record = _review_record(verdict, review_rounds)
                    review_round_findings.append(record)
                    all_review_findings.append(record)
                review_round_verified = list(state.verified_issues)
                review_round_advisory = len(state.advisory_notes)
                review_round_rejected = len(state.rejected_findings)
                review_agent_errors.extend(round_agent_errors)
                total_verified += len(review_round_verified)
                total_advisory += review_round_advisory
                total_rejected += review_round_rejected

            attempt_prompt_tokens = llm_resp.prompt_tokens + review_prompt_tokens
            attempt_completion_tokens = llm_resp.completion_tokens + review_completion_tokens
            attempt_cost = round(
                cost + _compute_cost_usd(self.config, review_prompt_tokens, review_completion_tokens),
                6,
            )

            if review_round_verified:
                unified_prompt = build_review_fix_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    review_round_verified,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                    language_profile=self.adapter.profile,
                )
                feedback = "Unified review fix requested for verified issues:\n" + "\n".join(
                    f"- [{issue.source_agent}] {issue.summary} ({issue.verdict_reason})"
                    for issue in review_round_verified
                )
                exhausted = attempt >= self.config.max_retries
                if exhausted:
                    needs_human = True
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.REVIEW_VERIFICATION,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=attempt_prompt_tokens,
                        completion_tokens=attempt_completion_tokens,
                        cost_usd=attempt_cost,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                        review_verified_count=len(review_round_verified),
                        review_advisory_count=review_round_advisory,
                        review_rejected_count=review_round_rejected,
                        review_findings=review_round_findings,
                        review_agent_errors=round_agent_errors,
                        needs_human=exhausted,
                    )
                )
                final_stage = VulnStage.REVIEW_VERIFICATION
                if exhausted:
                    break
                prompt = unified_prompt
                continue

            traces.append(
                RepairAttemptTrace(
                    attempt=attempt,
                    stage_reached=VulnStage.PASSED,
                    passed=True,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                    action=RepairAction.PATCH_APPLIED.value,
                    prompt_tokens=attempt_prompt_tokens,
                    completion_tokens=attempt_completion_tokens,
                    cost_usd=attempt_cost,
                    diff_lines=diff_lines,
                    patch_code=candidate_code,
                    review_verified_count=0,
                    review_advisory_count=review_round_advisory,
                    review_rejected_count=review_round_rejected,
                    review_findings=review_round_findings,
                    review_agent_errors=round_agent_errors,
                )
            )
            passed = True
            action = RepairAction.PATCH_APPLIED.value
            final_stage = VulnStage.PASSED
            business_passed = True
            poc_passed = True
            rescan_cleared = True
            final_diff_lines = diff_lines
            break

        if not passed:
            source_path.write_text(original_source, encoding="utf-8")

        total_duration_ms = sum(trace.duration_ms for trace in traces)
        total_prompt = sum(trace.prompt_tokens for trace in traces)
        total_completion = sum(trace.completion_tokens for trace in traces)
        total_cost = round(sum(trace.cost_usd for trace in traces), 6)
        adoption = passed and not destructive and (
            sample.is_false_positive or final_diff_lines <= self.diff_line_threshold
        )

        return VulnEvalResult(
            sample_id=sample.sample_id,
            title=sample.title,
            cwe=sample.cwe,
            severity=sample.severity,
            is_false_positive=sample.is_false_positive,
            expected_action=sample.expected_action,
            actual_action=action,
            pass_at_1=bool(traces and traces[0].passed),
            pass_within_k=passed,
            attempts_used=len(traces),
            max_retries=self.config.max_retries,
            final_stage=final_stage,
            business_test_passed=business_passed,
            poc_test_passed=poc_passed,
            rescan_cleared=rescan_cleared,
            destructive_patch=destructive,
            diff_lines=final_diff_lines,
            adoption=adoption,
            total_duration_ms=total_duration_ms,
            prompt_tokens=total_prompt,
            completion_tokens=total_completion,
            cost_usd=total_cost,
            root_cause=alert.root_cause,
            poc_generated=poc_generation is not None,
            poc_generation_attempts=poc_generation.attempts if poc_generation is not None else 0,
            poc_valid_on_vulnerable=bool(poc_generation and poc_generation.valid_on_vulnerable),
            generated_poc_fqcn=poc_generation.test_fqcn if poc_generation is not None else "",
            traces=traces,
            needs_human=needs_human,
            review_rounds=review_rounds,
            review_verified_count=total_verified,
            review_advisory_count=total_advisory,
            review_rejected_count=total_rejected,
            review_findings=all_review_findings,
            review_agent_errors=review_agent_errors,
            repair_state=state.to_dict() if self.multi_agent else {},
        )
