package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SpelEvalServiceBusinessTest {

    private SpelEvalService service;

    @BeforeEach
    void setUp() {
        service = new SpelEvalService();
    }

    @Test
    void evaluatesArithmeticExpression() {
        assertThat(service.evaluate("1 + 2")).isEqualTo(3);
        assertThat(service.evaluate("10 - 4")).isEqualTo(6);
    }
}
