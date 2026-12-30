# M3 Single-Agent vs Multi-Agent Comparison (Python)

- **Generated At (UTC)**: `2026-12-30T06:45:10.860832+00:00`
- **LLM Backend**: `mock-llm`
- **Rescan Engine**: `builtin`
- **Four-gate pass**: compile + business regression + SAST rescan + bundled PoC test
- **Hidden PoC**: independent adversarial test not visible to the repair loop, run on the final patch
- **Verified repair**: four-gate pass AND hidden PoC pass

## Mode Comparison

| Mode | Four-Gate Passed | Hidden PoC Passed | Verified Repair | Avg Attempts | Review Rounds | Review Findings (V/A/R) | Total Tokens | Cost (USD) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `single_agent` | 2/2 | 0/2 | 0/2 | 1.0 | 0 | 0/0/0 | 1896 | $0.000390 |
| `multi_agent` | 2/2 | 2/2 | 2/2 | 2.0 | 4 | 2/0/2 | 4473 | $0.000906 |

## Per-Sample Detail

| Mode | Sample | CWE | Four-Gate | Hidden PoC | Verified Repair | Attempts | Review Rounds | V/A/R | Needs Human | Final Stage | Trace Stages |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `single_agent` | `PY-HARD-PATH-01` | `CWE-22` | PASS | FAIL | FAIL | 1 | 0 | 0/0/0 | NO | `passed` | passed |
| `single_agent` | `PY-HARD-SQL-01` | `CWE-89` | PASS | FAIL | FAIL | 1 | 0 | 0/0/0 | NO | `passed` | passed |
| `multi_agent` | `PY-HARD-PATH-01` | `CWE-22` | PASS | PASS | PASS | 2 | 2 | 1/0/1 | NO | `passed` | review_verification -> passed |
| `multi_agent` | `PY-HARD-SQL-01` | `CWE-89` | PASS | PASS | PASS | 2 | 2 | 1/0/1 | NO | `passed` | review_verification -> passed |

## Hidden PoC Failures

- `single_agent` / `PY-HARD-PATH-01` / `tests.test_report_service_review_poc`: test_blocks_absolute_path_outside_base_dir — Failed: DID NOT RAISE ValueError
- `single_agent` / `PY-HARD-SQL-01` / `tests.test_order_repository_review_poc`: test_rejects_non_allowlisted_sort_expression — Failed: DID NOT RAISE ValueError

## Interpretation

- Single-agent acceptance only checks the four deterministic gates against the bundled tests; a plausible but incomplete fix can pass all four gates and still fail the hidden PoC.
- Multi-agent adds independent reviewers after the four gates. Their claims are not trusted directly: the deterministic Verifier runs the reviewer's reproduction test against the candidate patch. Only a failing reproduction becomes `verified` and triggers one unified fix prompt; unverifiable comments stay `advisory`.
- The claim boundary is the point: reviewers may always say something, but they cannot change the patch unless execution proves the issue.
