---
name: vuln-repair
description: Repair Java/Spring Boot or Python SAST vulnerabilities with a deterministic closed loop (alert parsing → CWE template retrieval → guarded patch → compile/syntax + business regression + SAST rescan + PoC verification, optional multi-agent review with deterministic verifier). Use when asked to fix a security finding, run the Java or Python repair benchmark, or extend the vulnerability repair pipeline in this repository.
---

# Vulnerability Repair Workflow

Use this skill when a Java/Spring Boot or Python SAST finding must be repaired and verified, or when the OWASP repair benchmark in this repository needs to be run or extended. `create_adapter` selects `JavaMavenAdapter` (`mvn test-compile`) or `PythonPytestAdapter` (`ast.parse` syntax check + `pytest`) from the target project.

## Core principle

A repair is accepted only when **all four deterministic gates pass**:

1. Compile or syntax check succeeds (`mvn test-compile` for Java, `ast.parse` for Python).
2. The existing business regression tests pass (`JUnit 5` / `pytest`).
3. The target CWE rule is cleared by the SAST rescan.
4. The PoC attack tests pass (the attack is blocked).

A patch that only silences the scanner is a failure. Never delete public methods, return fake constants, or weaken tests to make a gate pass.

With `--multi-agent`, three parallel review agents inspect a patch that passed the four gates, and a deterministic `FindingVerifier` runs their reproduction tests against the candidate patch. Only `verified` findings (a failing test or a reproduced SAST rule) trigger a unified fix; `advisory`/`rejected` findings are recorded but never block acceptance. Python collection/import errors are rejected rather than counted as verified. Run the Java hard-case comparison with `python -m agent.vuln.m2_benchmark --rescan-engine builtin --label mock`, and the Python hard-case comparison with `--project target-python-app --dataset agent/vuln/data/m3_hard_cases.json --mock-fixtures agent/vuln/fixtures/mock_hard_python --review-fixtures agent/vuln/fixtures/reviews_hard_python --hidden-tests agent/vuln/fixtures/hidden_tests_python --baseline-dir agent/vuln/fixtures/baseline_python --label python`.

## Run the built-in benchmark

Offline demo (no API key required):

```powershell
python -m agent.cli --mode vuln --mock
```

Run one sample:

```powershell
python -m agent.cli --mode vuln --mock --sample SQLI-01
```

Python mock benchmark (auto-selects Python dataset, templates, baseline and fixtures from `target-python-app`):

```powershell
python -m agent.cli --mode vuln --mock --project target-python-app --run-label m3_python_mock
python -m agent.cli --mode vuln --mock --multi-agent --project target-python-app --run-label m3_python_mock_multi
```

Real model run (OpenAI-compatible endpoint):

```powershell
$env:OPENAI_API_KEY="your-api-key"
$env:OPENAI_BASE_URL="https://api.deepseek.com/v1"
$env:LLM_MODEL="deepseek-chat"
python -m agent.cli --mode vuln --max-retries 3
```

20-sample extended benchmark (14 vulnerable + 6 false positives; real model only, because mock fixtures cover the original 7-sample set):

```powershell
$env:OPENAI_API_KEY="ollama"
$env:OPENAI_BASE_URL="http://127.0.0.1:11434/v1"
$env:LLM_MODEL="qwen3-vl:4b"
python -m agent.cli --mode vuln --dataset agent/vuln/data/owasp_java_benchmark_v2.json --max-retries 3 --run-label ollama_qwen3vl4b_20samples_official
```

Normalize a SARIF 2.1.0 report from Semgrep / CodeQL / Sonar:

```powershell
python -m agent.cli --mode vuln --sast-report reports/semgrep.sarif --project target-java-app
```

Use the real Semgrep CLI as the rescan gate (install with `python -m pip install semgrep`):

```powershell
python -m agent.cli --mode vuln --rescan-engine semgrep --mock --sample SQLI-01 --run-label semgrep_demo
```

Generate and validate a JUnit 5 PoC before repairing (real model required):

```powershell
python -m agent.cli --mode vuln --sample SQLI-01 --generate-poc --max-retries 3 --run-label poc_generated
```

Apply human review decisions:

```powershell
python -m agent.cli --mode vuln --dataset agent/vuln/data/owasp_java_benchmark_v2.json --review-file reviews.json --run-label reviewed
```

The repository also ships `action.yml` and `.github/workflows/security-repair.yml` for CI integration.

Outputs:

- `reports/vuln_eval_report.json` — machine-readable metrics and per-attempt traces
- `reports/vuln_eval_report.md` — human-readable evaluation report
- `reports/dashboard.html` — zero-dependency single-page dashboard

## Workflow for a new finding

1. Add a sample to `agent/vuln/data/owasp_java_samples.json` with `sample_id`, `cwe`, `severity`, `source_file`, `fqcn`, `alert`, `business_test`, `security_test`, `is_false_positive`, and an optional `root_cause`.
2. Add the vulnerable source under `target-java-app/src/main/java/...` and copy it to `agent/vuln/fixtures/baseline/...` (the baseline makes every run repeatable).
3. Add a business regression test (`*BusinessTest`) that passes on both vulnerable and fixed code.
4. Add a PoC attack test (`*SecurityTest`) tagged `@Tag("security-poc")` that fails on vulnerable code and passes after the fix. The tag keeps it out of the default `mvn test` suite.
5. Add or extend the CWE entry in `templates/cwe_rules.json` (recommended APIs, anti-patterns, business invariants, security checks).
6. If using `--mock`, add `agent/vuln/fixtures/mock/<sample_id>/attempt-N.java` fixtures. A false-positive sample returns `NO_ACTION_NEEDED`.
7. Run the benchmark and inspect the report and dashboard.

## Non-negotiable guardrails

- Public/protected method signatures must be preserved.
- Business tests must remain green after the repair.
- The target CWE must be absent from the rescan output.
- PoC tests must pass after the repair.
- A false-positive sample must be left unchanged and return `NO_ACTION_NEEDED`.
- Business and PoC test sources are injected into the repair prompt as immutable acceptance contracts; never modify or weaken them to make a repair pass.

## Key files

- `agent/vuln/orchestrator.py` — five-stage repair loop and rollback
- `agent/adapters/java_maven.py`, `agent/adapters/python_pytest.py`, `agent/adapters/python_sandbox.py` — language adapters and deterministic sandboxes
- `agent/vuln/security_scanner.py`, `agent/vuln/python_security_scanner.py` — lightweight built-in SAST rescan rules
- `target-python-app/` — Python/pytest target with standard and hard-case samples
- `agent/multi_agent/` — parallel reviewers, deterministic verifier and unified-fix prompts
- `agent/vuln/semgrep_scanner.py` — real Semgrep CLI rescan adapter
- `agent/vuln/poc_generator.py` — LLM PoC generation and vulnerable-baseline validation
- `agent/vuln/sarif_parser.py` — SARIF 2.1.0 alert normalization for Semgrep / CodeQL / Sonar
- `agent/vuln/review.py` — human adoption review ingestion
- `agent/vuln/patch_guard.py` — destructive-patch guard
- `agent/vuln/rule_templates.py` — CWE template retrieval
- `agent/vuln/reporter.py` — metrics aggregation
- `agent/vuln/dashboard.py` — static dashboard renderer
