package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HostDiagnosticsBusinessTest {

    private final HostDiagnostics service = new HostDiagnostics();

    @Test
    void buildsCommandForValidHost() {
        assertThat(String.join(" ", service.buildCommand("example.com"))).contains("example.com");
    }
}
