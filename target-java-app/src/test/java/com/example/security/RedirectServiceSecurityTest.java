package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class RedirectServiceSecurityTest {

    private final RedirectService service = new RedirectService();

    @Test
    void blocksExternalRedirect() {
        assertThatThrownBy(() -> service.resolve("https://evil.example/phish"))
                .isInstanceOf(SecurityException.class);
    }

    @Test
    void blocksProtocolRelativeRedirect() {
        assertThatThrownBy(() -> service.resolve("//evil.example/phish"))
                .isInstanceOf(SecurityException.class);
    }
}
