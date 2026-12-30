"""确定性 Verifier：用可执行测试或 SAST 规则复核审查发现，输出 verified/advisory/rejected。"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from agent.adapters.base import LanguageAdapter
from agent.vuln.models import VulnSample
from agent.vuln.state import FindingStatus, ReviewFinding, VerificationKind

_TEST_REFERENCE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


class FindingVerifier:
    """只认执行证据的 Verifier：不调用 LLM，不靠审查 Agent 自证。"""

    def __init__(self, adapter: LanguageAdapter) -> None:
        self.adapter = adapter

    def verify(
        self,
        finding: ReviewFinding,
        sample: VulnSample,
        candidate_source: str,
        source_path: Path,
    ) -> ReviewFinding:
        kind = (finding.verification_kind or VerificationKind.NONE.value).strip().lower()
        if kind == VerificationKind.SAST_RULE.value:
            return self._verify_sast(finding, sample, candidate_source, source_path)
        if kind in {VerificationKind.SECURITY_TEST.value, VerificationKind.REGRESSION_TEST.value}:
            return self._verify_test(finding, sample)
        return replace(
            finding,
            status=FindingStatus.ADVISORY,
            verdict_reason="No executable reproduction or SAST rule was provided; kept as advisory only.",
        )

    def _verify_sast(
        self,
        finding: ReviewFinding,
        sample: VulnSample,
        candidate_source: str,
        source_path: Path,
    ) -> ReviewFinding:
        cwe = finding.verification_cwe or sample.cwe
        rule_id = finding.verification_rule_id or None
        try:
            findings = self.adapter.run_sast(source_path, candidate_source, cwe=cwe, rule_id=rule_id)
        except Exception as exc:
            return replace(
                finding,
                status=FindingStatus.REJECTED,
                verdict_reason=f"SAST verification failed to run: {type(exc).__name__}: {exc}",
            )
        if findings:
            first = findings[0]
            return replace(
                finding,
                status=FindingStatus.VERIFIED,
                verdict_reason=(
                    f"SAST rescan reproduced {len(findings)} finding(s), "
                    f"e.g. L{first.line} [{first.rule_id}] {first.message}"
                ),
            )
        return replace(
            finding,
            status=FindingStatus.REJECTED,
            verdict_reason="SAST rescan did not reproduce the reported rule/CWE.",
        )

    def _verify_test(self, finding: ReviewFinding, sample: VulnSample) -> ReviewFinding:
        test_code = (finding.verification_test_code or "").strip()
        if not test_code:
            return replace(
                finding,
                status=FindingStatus.ADVISORY,
                verdict_reason="Test verification requested but no test_code was provided.",
            )
        raw_reference = (finding.verification_test_fqcn or "").strip() or self.adapter.infer_test_reference(
            test_code
        )
        test_reference = self.adapter.normalize_test_reference(raw_reference)
        if not test_reference:
            return replace(
                finding,
                status=FindingStatus.ADVISORY,
                verdict_reason="Could not infer a test reference from test_code.",
            )
        if not _TEST_REFERENCE_RE.match(test_reference):
            return replace(
                finding,
                status=FindingStatus.REJECTED,
                verdict_reason=f"Invalid verification test FQCN/test reference: {test_reference!r}",
            )
        test_path = self.adapter.test_source_path(test_reference)
        if test_path.exists():
            return replace(
                finding,
                status=FindingStatus.REJECTED,
                verdict_reason=f"Verification test path already exists and will not be overwritten: {test_path.name}",
            )

        try:
            test_path.parent.mkdir(parents=True, exist_ok=True)
            test_path.write_text(test_code.rstrip() + "\n", encoding="utf-8")
            try:
                compiled, errors, _ = self.adapter.compile_or_syntax_check()
                if not compiled:
                    detail = errors[0].message if errors else "compile failed"
                    return replace(
                        finding,
                        status=FindingStatus.REJECTED,
                        verdict_reason=f"Verification test did not compile: {detail}",
                    )
                passed, failures, _, _ = self.adapter.run_poc(test_reference, sample.fqcn)
                if passed:
                    return replace(
                        finding,
                        status=FindingStatus.REJECTED,
                        verdict_reason="Reproduction test passed on the candidate patch; issue not reproduced.",
                    )
                executable_failures = [
                    failure for failure in failures if failure.failure_type != "CollectionError"
                ]
                if executable_failures:
                    detail = "; ".join(
                        f"{failure.test_method}: {failure.message}" for failure in executable_failures[:3]
                    )
                    return replace(
                        finding,
                        status=FindingStatus.VERIFIED,
                        verification_test_fqcn=test_reference,
                        verdict_reason=f"Reproduction test failed on candidate patch: {detail}",
                    )
                if failures:
                    detail = "; ".join(failure.message for failure in failures[:3])
                    return replace(
                        finding,
                        status=FindingStatus.REJECTED,
                        verdict_reason=f"Verification test failed to collect or import: {detail}",
                    )
                return replace(
                    finding,
                    status=FindingStatus.REJECTED,
                    verdict_reason="Verification test did not execute or produced no test failure.",
                )
            finally:
                try:
                    test_path.unlink(missing_ok=True)
                except OSError:
                    pass
        except Exception as exc:
            return replace(
                finding,
                status=FindingStatus.REJECTED,
                verdict_reason=f"Verification execution error: {type(exc).__name__}: {exc}",
            )

