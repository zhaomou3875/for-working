package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class SpelEvalServiceSecurityTest {

    private SpelEvalService service;

    @BeforeEach
    void setUp() {
        service = new SpelEvalService();
    }

    @Test
    void blocksTypeReferenceExpression() {
        assertThatThrownBy(() -> service.evaluate("T(java.lang.String).valueOf(12345)"))
                .isInstanceOf(Exception.class);
    }
}
