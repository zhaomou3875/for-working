# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-30T06:44:23.315631+00:00`
- **LLM Backend**: `mock-llm`
- **Samples**: `4` (positive `3` / false-positive `1`)
- **Repair Pass@1**: `1/3` (`33.33%`)
- **Repair Pass@K**: `3/3` (`100.0%`)
- **False-Positive Identification**: `1/1` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `100.0%`
- **Adoption Rate**: `100.0%`
- **Manual Reviews / Adoptions**: `0` / `0` (`0.0%`)
- **Avg Attempts / Positive**: `1.67`
- **Total Tokens / Cost**: `5259` tokens (`$0.001047`)
- **Avg Time / Sample**: `3.48s`
- **Multi-Agent Review Rounds**: `3`
- **Review Findings (Verified / Advisory / Rejected)**: `0` / `1` / `0`
- **Needs Human Review**: `0`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines | Review Rounds | Verified Issues |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `SQLI-PY-01` | `CWE-89` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 4 | 1 | 0 |
| `CMDI-PY-01` | `CWE-78` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 4 | 1 | 0 |
| `PATH-PY-01` | `CWE-22` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 10 | 1 | 0 |
| `FP-SQL-PY-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |

## Multi-Agent Review

- **Review Findings**: `1` total, `0` verified, `1` advisory, `0` rejected, `0` agent error(s)
- **Needs Human Review**: `0` sample(s) exhausted the repair budget with verified issues

### Reviewer Precision

| Reviewer | Proposed | Verified | Advisory | Rejected | Precision |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `regression_compatibility` | 1 | 0 | 1 | 0 | 0.0% |

### Review Findings

| Sample | Round | Reviewer | Status | Kind | Summary | Verdict |
| :--- | :---: | :--- | :---: | :--- | :--- | :--- |
| `SQLI-PY-01` | 1 | `regression_compatibility` | `advisory` | `none` | Consider documenting why the username lookup returns a tuple. | No executable reproduction or SAST rule was provided; kept as advisory only. |

## Repair Traces

### `SQLI-PY-01` — SQL 注入：用户名 f-string 拼接查询
- **Root Cause**: User-controlled username is interpolated into a SQL statement, changing the query structure.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (1770 ms, 911 tokens, diff 3 lines)
  - Rescan Finding (L10): SQL keyword appears with string interpolation/concatenation.
- **Attempt 2**: PASSED, action=`patch_applied` (3526 ms, 1006 tokens, diff 4 lines)
  - Review [advisory] `regression_compatibility`: Consider documenting why the username lookup returns a tuple. — No executable reproduction or SAST rule was provided; kept as advisory only.

### `CMDI-PY-01` — OS 命令注入：subprocess shell=True 拼接用户输入
- **Root Cause**: User-controlled input is embedded in a shell command string passed to subprocess with shell=True.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (1741 ms, 820 tokens, diff 2 lines)
  - Rescan Finding (L16): subprocess is invoked with shell=True on a dynamic command.
- **Attempt 2**: PASSED, action=`patch_applied` (3492 ms, 936 tokens, diff 4 lines)

### `PATH-PY-01` — 路径遍历：文件读取直接使用用户提供的相对路径
- **Root Cause**: A user-controlled filename is joined to a base directory without verifying the resolved path stays inside the base directory.
- **Attempt 1**: PASSED, action=`patch_applied` (3411 ms, 849 tokens, diff 10 lines)

### `FP-SQL-PY-01` — 误报负样本：查询已使用 sqlite 参数绑定
- **Root Cause**: False positive: the query uses a ? placeholder and binds username in a parameter tuple.
- **Attempt 1**: PASSED, action=`no_action_needed` (0 ms, 737 tokens, diff 0 lines)
