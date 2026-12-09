# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-09T06:46:15.799067+00:00`
- **LLM Backend**: `qwen3-vl:4b`
- **Samples**: `7` (positive `5` / false-positive `2`)
- **Repair Pass@1**: `1/5` (`20.0%`)
- **Repair Pass@K**: `1/5` (`20.0%`)
- **False-Positive Identification**: `2/2` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `20.0%`
- **Adoption Rate**: `42.86%`
- **Avg Attempts / Positive**: `2.4`
- **Total Tokens / Cost**: `19503` tokens (`$0.005227`)
- **Avg Time / Sample**: `20.93s`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `SQLI-01` | `CWE-89` | `Critical` | vulnerability | FAIL | FAIL | 3/3 | `compile` | N/A | N/A | N/A | NO | 0 |
| `PATH-01` | `CWE-22` | `High` | vulnerability | FAIL | FAIL | 3/3 | `poc_verification` | N/A | N/A | N/A | NO | 0 |
| `SSRF-01` | `CWE-918` | `High` | vulnerability | FAIL | FAIL | 2/3 | `llm_error` | N/A | N/A | N/A | NO | 0 |
| `SPEL-01` | `CWE-94` | `Critical` | vulnerability | FAIL | FAIL | 3/3 | `rescan` | N/A | N/A | N/A | NO | 0 |
| `SECRET-01` | `CWE-798` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 11 |
| `FP-SQL-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-PATH-01` | `CWE-22` | `High` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |

## Repair Traces

### `SQLI-01` — SQL 注入：用户查询条件字符串拼接
- **Attempt 1**: FAILED at `compile`, action=`patch_applied` (6040 ms, 1395 tokens, diff 14 lines)
  - Compile Error (L27): 找不到符号
  - Compile Error (L27): 找不到符号
- **Attempt 2**: FAILED at `compile`, action=`patch_applied` (5783 ms, 1606 tokens, diff 14 lines)
  - Compile Error (L27): 找不到符号
  - Compile Error (L27): 找不到符号
- **Attempt 3**: FAILED at `compile`, action=`patch_applied` (5789 ms, 1606 tokens, diff 14 lines)
  - Compile Error (L27): 找不到符号
  - Compile Error (L27): 找不到符号

### `PATH-01` — 路径遍历：文件下载接口直接拼接用户文件名
- **Attempt 1**: FAILED at `poc_verification`, action=`patch_applied` (13076 ms, 1060 tokens, diff 4 lines)
  - PoC Failure (`blocksNestedPathTraversal`): Expecting actual throwable to be an instance of:
  java.lang.SecurityException
but was:
  java.nio.file.NoSuchFileException: C:\Users\hp-pc\AppData\Local\Temp\junit10346079671002788367\public\..\..\secret.txt
 at java.base/sun.nio.fs.WindowsException.translateToIOException(WindowsException.java:85)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:103)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:108)
 ...(84 remaining lines not displayed - this can be changed with Assertions.setMaxStackTraceElementsDisplayed)
  - PoC Failure (`blocksRelativePathTraversal`): Expecting code to raise a throwable.
- **Attempt 2**: FAILED at `poc_verification`, action=`patch_applied` (12589 ms, 1327 tokens, diff 4 lines)
  - PoC Failure (`blocksNestedPathTraversal`): Expecting actual throwable to be an instance of:
  java.lang.SecurityException
but was:
  java.nio.file.NoSuchFileException: C:\Users\hp-pc\AppData\Local\Temp\junit16723855535105308436\public\..\..\secret.txt
 at java.base/sun.nio.fs.WindowsException.translateToIOException(WindowsException.java:85)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:103)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:108)
 ...(84 remaining lines not displayed - this can be changed with Assertions.setMaxStackTraceElementsDisplayed)
  - PoC Failure (`blocksRelativePathTraversal`): Expecting code to raise a throwable.
- **Attempt 3**: FAILED at `poc_verification`, action=`patch_applied` (12551 ms, 1327 tokens, diff 4 lines)
  - PoC Failure (`blocksNestedPathTraversal`): Expecting actual throwable to be an instance of:
  java.lang.SecurityException
but was:
  java.nio.file.NoSuchFileException: C:\Users\hp-pc\AppData\Local\Temp\junit12003001573355047663\public\..\..\secret.txt
 at java.base/sun.nio.fs.WindowsException.translateToIOException(WindowsException.java:85)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:103)
 at java.base/sun.nio.fs.WindowsException.rethrowAsIOException(WindowsException.java:108)
 ...(84 remaining lines not displayed - this can be changed with Assertions.setMaxStackTraceElementsDisplayed)
  - PoC Failure (`blocksRelativePathTraversal`): Expecting code to raise a throwable.

### `SSRF-01` — SSRF：服务端请求目标未校验内网地址
- **Attempt 1**: FAILED at `compile`, action=`patch_applied` (44784 ms, 4096 tokens, diff 308 lines)
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L2): 需要 class、interface、enum 或 record
  - Compile Error (L314): 进行语法分析时已到达文件结尾
  - Compile Error (L32): 'try' 不带有 'catch', 'finally' 或资源声明
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L1): 非法字符: '`'
  - Compile Error (L2): 需要 class、interface、enum 或 record
  - Compile Error (L314): 进行语法分析时已到达文件结尾
  - Compile Error (L32): 'try' 不带有 'catch', 'finally' 或资源声明
- **Attempt 2**: FAILED at `llm_error`, action=`failed` (396 ms, 0 tokens, diff 0 lines)

### `SPEL-01` — SpEL 注入：StandardEvaluationContext 解析用户表达式
- **Attempt 1**: FAILED at `rescan`, action=`patch_applied` (11453 ms, 998 tokens, diff 8 lines)
  - Rescan Finding (L5): SpEL expression evaluated with StandardEvaluationContext.
- **Attempt 2**: FAILED at `rescan`, action=`patch_applied` (9406 ms, 1164 tokens, diff 7 lines)
  - Rescan Finding (L5): SpEL expression evaluated with StandardEvaluationContext.
- **Attempt 3**: FAILED at `rescan`, action=`patch_applied` (9389 ms, 1146 tokens, diff 7 lines)
  - Rescan Finding (L5): SpEL expression evaluated with StandardEvaluationContext.

### `SECRET-01` — 硬编码凭证：JWT 密钥写死在源码中
- **Attempt 1**: PASSED, action=`patch_applied` (12823 ms, 1192 tokens, diff 11 lines)

### `FP-SQL-01` — 误报负样本：排序字段拼接前已做枚举白名单校验
- **Attempt 1**: PASSED, action=`no_action_needed` (223 ms, 715 tokens, diff 0 lines)

### `FP-PATH-01` — 误报负样本：文件路径已 normalize 且校验 baseDir 前缀
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (1969 ms, 954 tokens, diff 0 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (247 ms, 917 tokens, diff 0 lines)
