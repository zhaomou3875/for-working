# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-09T08:51:53.271427+00:00`
- **LLM Backend**: `mock-llm`
- **Samples**: `7` (positive `5` / false-positive `2`)
- **Repair Pass@1**: `1/5` (`20.0%`)
- **Repair Pass@K**: `5/5` (`100.0%`)
- **False-Positive Identification**: `2/2` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `100.0%`
- **Adoption Rate**: `100.0%`
- **Manual Reviews / Adoptions**: `0` / `0` (`0.0%`)
- **Avg Attempts / Positive**: `1.8`
- **Total Tokens / Cost**: `14482` tokens (`$0.002951`)
- **Avg Time / Sample**: `11.82s`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `SQLI-01` | `CWE-89` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 17 |
| `PATH-01` | `CWE-22` | `High` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 9 |
| `SSRF-01` | `CWE-918` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 28 |
| `SPEL-01` | `CWE-94` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 8 |
| `SECRET-01` | `CWE-798` | `Medium` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 22 |
| `FP-SQL-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-PATH-01` | `CWE-22` | `High` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |

## Repair Traces

### `SQLI-01` — SQL 注入：用户查询条件字符串拼接
- **Root Cause**: User-controlled input is concatenated into a SQL statement, changing the query structure.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (13193 ms, 1700 tokens, diff 6 lines)
  - Rescan Finding (L25): SQL keyword appears together with string concatenation.
- **Attempt 2**: PASSED, action=`patch_applied` (10507 ms, 1972 tokens, diff 17 lines)

### `PATH-01` — 路径遍历：文件下载接口直接拼接用户文件名
- **Root Cause**: A user-controlled file name is resolved against a base directory without canonicalization and prefix validation.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (6463 ms, 1188 tokens, diff 6 lines)
  - Rescan Finding (L18): File read sink without normalize/startsWith guard.
- **Attempt 2**: PASSED, action=`patch_applied` (9653 ms, 1349 tokens, diff 9 lines)

### `SSRF-01` — SSRF：服务端请求目标未校验内网地址
- **Root Cause**: A user-controlled URL is accepted without restricting scheme, host or resolved IP ranges.
- **Attempt 1**: PASSED, action=`patch_applied` (9366 ms, 1257 tokens, diff 28 lines)

### `SPEL-01` — SpEL 注入：StandardEvaluationContext 解析用户表达式
- **Root Cause**: User-controlled expression is evaluated with a StandardEvaluationContext, enabling type references and method invocation.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (6552 ms, 1063 tokens, diff 6 lines)
  - Rescan Finding (L5): SpEL expression evaluated with StandardEvaluationContext.
- **Attempt 2**: PASSED, action=`patch_applied` (9657 ms, 1180 tokens, diff 8 lines)

### `SECRET-01` — 硬编码凭证：JWT 密钥写死在源码中
- **Root Cause**: A secret is stored as a source-code literal, exposing it to every repository reader and build artifact.
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (6745 ms, 1410 tokens, diff 6 lines)
  - Rescan Finding (L5): Hardcoded credential literal assigned to a secret-like field.
- **Attempt 2**: PASSED, action=`patch_applied` (10635 ms, 1583 tokens, diff 22 lines)

### `FP-SQL-01` — 误报负样本：排序字段拼接前已做枚举白名单校验
- **Root Cause**: False positive: ORDER BY sortKey is constrained to an enum whitelist, so no user-controlled SQL fragment reaches the query.
- **Attempt 1**: PASSED, action=`no_action_needed` (0 ms, 831 tokens, diff 0 lines)

### `FP-PATH-01` — 误报负样本：文件路径已 normalize 且校验 baseDir 前缀
- **Root Cause**: False positive: the path is normalized and prefix-checked before Files.readString, so traversal candidates are rejected.
- **Attempt 1**: PASSED, action=`no_action_needed` (0 ms, 949 tokens, diff 0 lines)
