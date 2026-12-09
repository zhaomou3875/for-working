package com.example.billing;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class RetryPolicyEvaluatorTest {

    @Test
    void testShouldRetryBoundaryAndStatusCodes() {
        RetryPolicyEvaluator evaluator = new RetryPolicyEvaluator(3, 100, 1000);
        assertTrue(evaluator.shouldRetry(1, 503));
        assertTrue(evaluator.shouldRetry(2, 429));
        assertFalse(evaluator.shouldRetry(3, 503));
        assertFalse(evaluator.shouldRetry(1, 400));
        assertFalse(evaluator.shouldRetry(1, 200));
        assertThrows(IllegalArgumentException.class, () -> evaluator.shouldRetry(0, 500));
    }

    @Test
    void testComputeBackoffExponentialAndCapped() {
        RetryPolicyEvaluator evaluator = new RetryPolicyEvaluator(5, 100, 500);
        assertEquals(100L, evaluator.computeBackoffMs(0));
        assertEquals(200L, evaluator.computeBackoffMs(1));
        assertEquals(400L, evaluator.computeBackoffMs(2));
        assertEquals(500L, evaluator.computeBackoffMs(3));
        assertEquals(500L, evaluator.computeBackoffMs(35));
        assertThrows(IllegalArgumentException.class, () -> evaluator.computeBackoffMs(-1));
    }

    @Test
    void testConstructorValidation() {
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(0, 100, 500));
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(3, -1, 500));
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(3, 600, 500));
    }
}
