package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class HostDiagnosticsSecurityTest {

    private final HostDiagnostics service = new HostDiagnostics();

    @Test
    void rejectsShellMetacharacters() {
        assertThatThrownBy(() -> service.buildCommand("example.com; rm -rf /"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsCommandSubstitution() {
        assertThatThrownBy(() -> service.buildCommand("example.com$(whoami)"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
