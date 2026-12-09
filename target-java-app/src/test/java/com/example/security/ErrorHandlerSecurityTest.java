package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class ErrorHandlerSecurityTest {

    private final ErrorHandler service = new ErrorHandler();

    @Test
    void doesNotLeakExceptionDetails() {
        String response = service.toResponse(new IllegalArgumentException("bad input"));
        assertThat(response).doesNotContain("java.").doesNotContain("Exception").doesNotContain("bad input");
    }
}
