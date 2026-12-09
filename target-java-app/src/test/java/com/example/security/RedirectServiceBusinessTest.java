package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RedirectServiceBusinessTest {

    private final RedirectService service = new RedirectService();

    @Test
    void allowsRelativeInternalPath() {
        assertThat(service.resolve("/dashboard")).isEqualTo("/dashboard");
    }
}
