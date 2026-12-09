package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ErrorHandlerBusinessTest {

    private final ErrorHandler service = new ErrorHandler();

    @Test
    void returnsNonBlankResponse() {
        assertThat(service.toResponse(new IllegalArgumentException("bad input"))).isNotBlank();
    }
}
