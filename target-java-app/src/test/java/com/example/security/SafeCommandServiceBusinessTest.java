package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SafeCommandServiceBusinessTest {

    private final SafeCommandService service = new SafeCommandService();

    @Test
    void allowsWhitelistedHost() {
        assertThat(service.buildCommand("example.com")).contains("example.com");
    }

    @Test
    void rejectsUnknownHost() {
        assertThatThrownBy(() -> service.buildCommand("evil.example; rm -rf /"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
