package com.example.billing;

/**
 * 重试策略评估器：负责判断是否可重试以及计算带上限的指数退避时间。
 */
public class RetryPolicyEvaluator {

    private final int maxAttempts;
    private final long baseDelayMs;
    private final long maxDelayMs;

    public RetryPolicyEvaluator(int maxAttempts, long baseDelayMs, long maxDelayMs) {
        if (maxAttempts <= 0) {
            throw new IllegalArgumentException("maxAttempts must be positive");
        }
        if (baseDelayMs < 0 || maxDelayMs < baseDelayMs) {
            throw new IllegalArgumentException("Invalid delay bounds");
        }
        this.maxAttempts = maxAttempts;
        this.baseDelayMs = baseDelayMs;
        this.maxDelayMs = maxDelayMs;
    }

    /** 判断当前尝试次数和 HTTP 状态码是否满足重试条件（仅 429 与 5xx 允许重试）。 */
    public boolean shouldRetry(int currentAttempt, int httpStatusCode) {
        if (currentAttempt <= 0) {
            throw new IllegalArgumentException("currentAttempt must be >= 1");
        }
        if (currentAttempt >= maxAttempts) {
            return false;
        }
        return httpStatusCode == 429 || (httpStatusCode >= 500 && httpStatusCode < 600);
    }

    /** 计算第 attemptIndex 次退避等待毫秒数，使用防溢出保护并封顶至 maxDelayMs。 */
    public long computeBackoffMs(int attemptIndex) {
        if (attemptIndex < 0) {
            throw new IllegalArgumentException("attemptIndex must be >= 0");
        }
        // 避免位移过大导致 long 溢出或无意义乘法
        if (attemptIndex >= 30) {
            return maxDelayMs;
        }
        long multiplier = 1L << attemptIndex;
        if (baseDelayMs > 0 && multiplier > maxDelayMs / baseDelayMs) {
            return maxDelayMs;
        }
        long rawDelay = baseDelayMs * multiplier;
        return Math.min(rawDelay, maxDelayMs);
    }
}
