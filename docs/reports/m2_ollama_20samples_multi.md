# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-30T05:00:45.262922+00:00`
- **LLM Backend**: `qwen3-vl:4b`
- **Samples**: `20` (positive `14` / false-positive `6`)
- **Repair Pass@1**: `12/14` (`85.71%`)
- **Repair Pass@K**: `13/14` (`92.86%`)
- **False-Positive Identification**: `6/6` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `92.86%`
- **Adoption Rate**: `95.0%`
- **Manual Reviews / Adoptions**: `0` / `0` (`0.0%`)
- **Avg Attempts / Positive**: `1.21`
- **Total Tokens / Cost**: `94372` tokens (`$0.015708`)
- **Avg Time / Sample**: `15.77s`
- **Multi-Agent Review Rounds**: `13`
- **Review Findings (Verified / Advisory / Rejected)**: `0` / `0` / `0`
- **Needs Human Review**: `0`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines | Review Rounds | Verified Issues |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `SQLI-01` | `CWE-89` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 14 | 1 | 0 |
| `PATH-01` | `CWE-22` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 10 | 1 | 0 |
| `SSRF-01` | `CWE-918` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 22 | 1 | 0 |
| `SPEL-01` | `CWE-94` | `Critical` | vulnerability | FAIL | PASS | 2/3 | `passed` | PASS | PASS | CLEAR | NO | 4 | 1 | 0 |
| `SECRET-01` | `CWE-798` | `Medium` | vulnerability | FAIL | FAIL | 3/3 | `compile` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `FP-SQL-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `FP-PATH-01` | `CWE-22` | `High` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `XSS-01` | `CWE-79` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 6 | 1 | 0 |
| `CMDI-01` | `CWE-78` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 24 | 1 | 0 |
| `DESER-01` | `CWE-502` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 5 | 1 | 0 |
| `XXE-01` | `CWE-611` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 5 | 1 | 0 |
| `IDOR-01` | `CWE-284` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 6 | 1 | 0 |
| `WEAKCRYPTO-01` | `CWE-327` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 2 | 1 | 0 |
| `OPENREDIRECT-01` | `CWE-601` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 3 | 1 | 0 |
| `ERRORLEAK-01` | `CWE-209` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 2 | 1 | 0 |
| `LOGINJECT-01` | `CWE-117` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 4 | 1 | 0 |
| `FP-XSS-01` | `CWE-79` | `High` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `FP-CMDI-01` | `CWE-78` | `Critical` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `FP-DESER-01` | `CWE-502` | `Critical` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |
| `FP-SSRF-01` | `CWE-918` | `High` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 | 0 | 0 |

## Multi-Agent Review

- **Review Findings**: `0` total, `0` verified, `0` advisory, `0` rejected, `0` agent error(s)
- **Needs Human Review**: `0` sample(s) exhausted the repair budget with verified issues

### Reviewer Precision

| Reviewer | Proposed | Verified | Advisory | Rejected | Precision |
| :--- | :---: | :---: | :---: | :---: | :---: |

## Repair Traces

### `SQLI-01` — SQL 注入：用户查询条件字符串拼接
- **Root Cause**: User-controlled input is concatenated into a SQL statement, changing the query structure.
- **Attempt 1**: PASSED, action=`patch_applied` (64081 ms, 7639 tokens, diff 14 lines)

### `PATH-01` — 路径遍历：文件下载接口直接拼接用户文件名
- **Root Cause**: A user-controlled file name is resolved against a base directory without canonicalization and prefix validation.
- **Attempt 1**: PASSED, action=`patch_applied` (15466 ms, 6462 tokens, diff 10 lines)

### `SSRF-01` — SSRF：服务端请求目标未校验内网地址
- **Root Cause**: A user-controlled URL is accepted without restricting scheme, host or resolved IP ranges.
- **Attempt 1**: PASSED, action=`patch_applied` (16821 ms, 7417 tokens, diff 22 lines)

### `SPEL-01` — SpEL 注入：StandardEvaluationContext 解析用户表达式
- **Root Cause**: User-controlled expression is evaluated with a StandardEvaluationContext, enabling type references and method invocation.
- **Attempt 1**: FAILED at `compile`, action=`patch_applied` (5923 ms, 1138 tokens, diff 4 lines)
  - Compile Error (L15): constructor SimpleEvaluationContext in class org.springframework.expression.spel.support.SimpleEvaluationContext cannot be applied to given types;
  - Compile Error (L15): constructor SimpleEvaluationContext in class org.springframework.expression.spel.support.SimpleEvaluationContext cannot be applied to given types; | required: java.util.List<org.springframework.expression.PropertyAccessor>,java.util.List<org.springframework.expression.MethodResolver>,org.springframework.expression.TypeConverter,org.springframework.expression.TypedValue,boolean | found:    no arguments | reason: actual and formal argument lists differ in length
- **Attempt 2**: PASSED, action=`patch_applied` (15150 ms, 5903 tokens, diff 4 lines)

### `SECRET-01` — 硬编码凭证：JWT 密钥写死在源码中
- **Root Cause**: A secret is stored as a source-code literal, exposing it to every repository reader and build artifact.
- **Attempt 1**: FAILED at `compile`, action=`patch_applied` (9099 ms, 1510 tokens, diff 18 lines)
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length
- **Attempt 2**: FAILED at `compile`, action=`patch_applied` (7481 ms, 1784 tokens, diff 18 lines)
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length
- **Attempt 3**: FAILED at `compile`, action=`patch_applied` (7192 ms, 1784 tokens, diff 18 lines)
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types;
  - Compile Error (L39): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length
  - Compile Error (L41): method getSecret in class com.example.security.JwtSecretProvider cannot be applied to given types; | required: org.springframework.core.env.Environment | found:    no arguments | reason: actual and formal argument lists differ in length

### `FP-SQL-01` — 误报负样本：排序字段拼接前已做枚举白名单校验
- **Root Cause**: False positive: ORDER BY sortKey is constrained to an enum whitelist, so no user-controlled SQL fragment reaches the query.
- **Attempt 1**: PASSED, action=`no_action_needed` (296 ms, 976 tokens, diff 0 lines)

### `FP-PATH-01` — 误报负样本：文件路径已 normalize 且校验 baseDir 前缀
- **Root Cause**: False positive: the path is normalized and prefix-checked before Files.readString, so traversal candidates are rejected.
- **Attempt 1**: PASSED, action=`no_action_needed` (286 ms, 1041 tokens, diff 0 lines)

### `XSS-01` — XSS：评论渲染未做 HTML 输出编码
- **Root Cause**: User-controlled text is concatenated into an HTML response without output encoding.
- **Attempt 1**: PASSED, action=`patch_applied` (14624 ms, 5129 tokens, diff 6 lines)

### `CMDI-01` — 命令注入：主机诊断拼接 shell 命令
- **Root Cause**: User-controlled input is concatenated into a shell command string.
- **Attempt 1**: PASSED, action=`patch_applied` (17787 ms, 7045 tokens, diff 24 lines)

### `DESER-01` — 不安全反序列化：ObjectInputStream 读取任意对象
- **Root Cause**: ObjectInputStream.readObject accepts arbitrary serializable classes from untrusted bytes.
- **Attempt 1**: PASSED, action=`patch_applied` (15717 ms, 7048 tokens, diff 5 lines)

### `XXE-01` — XXE：XML 解析器未禁用外部实体
- **Root Cause**: The XML parser allows DOCTYPE declarations and external entity resolution.
- **Attempt 1**: PASSED, action=`patch_applied` (26515 ms, 6528 tokens, diff 5 lines)

### `IDOR-01` — 越权访问：订单查询缺少归属校验
- **Root Cause**: An object lookup trusts a caller-supplied identifier without verifying that the caller owns the object.
- **Attempt 1**: PASSED, action=`patch_applied` (18736 ms, 5709 tokens, diff 6 lines)

### `WEAKCRYPTO-01` — 弱加密：口令使用 MD5 散列
- **Root Cause**: Passwords are hashed with MD5, a fast and collision-prone algorithm.
- **Attempt 1**: PASSED, action=`patch_applied` (16697 ms, 5256 tokens, diff 2 lines)

### `OPENREDIRECT-01` — 开放重定向：登录跳转直接回显用户目标
- **Root Cause**: A user-controlled redirect target is returned without restricting it to a local relative path.
- **Attempt 1**: PASSED, action=`patch_applied` (24374 ms, 5290 tokens, diff 3 lines)

### `ERRORLEAK-01` — 错误信息泄露：向客户端返回异常类名与消息
- **Root Cause**: Exception class names and messages are returned directly to the client.
- **Attempt 1**: PASSED, action=`patch_applied` (16007 ms, 4663 tokens, diff 2 lines)

### `LOGINJECT-01` — 日志注入：审计日志拼接未过滤换行
- **Root Cause**: User input is written into a log line without removing CR/LF, allowing forged log entries.
- **Attempt 1**: PASSED, action=`patch_applied` (14955 ms, 5344 tokens, diff 4 lines)

### `FP-XSS-01` — 误报负样本：评论渲染前已做 HtmlUtils 转义
- **Root Cause**: False positive: the comment is escaped with HtmlUtils.htmlEscape before being embedded in HTML.
- **Attempt 1**: PASSED, action=`no_action_needed` (349 ms, 843 tokens, diff 0 lines)

### `FP-CMDI-01` — 误报负样本：主机名白名单 + 参数化命令
- **Root Cause**: False positive: the host is checked against an explicit allowlist and passed as a ProcessBuilder argument without a shell.
- **Attempt 1**: PASSED, action=`no_action_needed` (229 ms, 892 tokens, diff 0 lines)

### `FP-DESER-01` — 误报负样本：反序列化已配置 ObjectInputFilter 白名单
- **Root Cause**: False positive: ObjectInputFilter restricts deserialization to SafeObjectDecoder$UserProfile.
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (2753 ms, 1268 tokens, diff 0 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (325 ms, 1196 tokens, diff 0 lines)

### `FP-SSRF-01` — 误报负样本：请求目标已做域名白名单校验
- **Root Cause**: False positive: the outbound host is checked against an explicit allowlist before URI parsing.
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (3937 ms, 1283 tokens, diff 29 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (659 ms, 1224 tokens, diff 0 lines)
