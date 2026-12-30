# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-30T06:53:33.253572+00:00`
- **LLM Backend**: `qwen3-vl:4b`
- **Samples**: `4` (positive `3` / false-positive `1`)
- **Repair Pass@1**: `2/3` (`66.67%`)
- **Repair Pass@K**: `3/3` (`100.0%`)
- **False-Positive Identification**: `1/1` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `100.0%`
- **Adoption Rate**: `100.0%`
- **Manual Reviews / Adoptions**: `0` / `0` (`0.0%`)
- **Avg Attempts / Positive**: `1.33`
- **Total Tokens / Cost**: `5162` tokens (`$0.000924`)
- **Avg Time / Sample**: `12.69s`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `SQLI-PY-01` | `CWE-89` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 4 |
| `CMDI-PY-01` | `CWE-78` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 4 |
| `PATH-PY-01` | `CWE-22` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 6 |
| `FP-SQL-PY-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |

## Repair Traces

### `SQLI-PY-01` — SQL 注入：用户名 f-string 拼接查询
- **Root Cause**: User-controlled username is interpolated into a SQL statement, changing the query structure.
- **Attempt 1**: FAILED at `compile`, action=`patch_applied` (30218 ms, 1097 tokens, diff 10 lines)
  - Compile Error (L1): unterminated triple-quoted string literal (detected at line 7)
- **Attempt 2**: PASSED, action=`patch_applied` (10045 ms, 1129 tokens, diff 4 lines)

### `CMDI-PY-01` — OS 命令注入：subprocess shell=True 拼接用户输入
- **Root Cause**: User-controlled input is embedded in a shell command string passed to subprocess with shell=True.
- **Attempt 1**: PASSED, action=`patch_applied` (5141 ms, 1020 tokens, diff 4 lines)

### `PATH-PY-01` — 路径遍历：文件读取直接使用用户提供的相对路径
- **Root Cause**: A user-controlled filename is joined to a base directory without verifying the resolved path stays inside the base directory.
- **Attempt 1**: PASSED, action=`patch_applied` (5047 ms, 1000 tokens, diff 6 lines)

### `FP-SQL-PY-01` — 误报负样本：查询已使用 sqlite 参数绑定
- **Root Cause**: False positive: the query uses a ? placeholder and binds username in a parameter tuple.
- **Attempt 1**: PASSED, action=`no_action_needed` (290 ms, 916 tokens, diff 0 lines)
