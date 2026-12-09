package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class PasswordHasherSecurityTest {

    private final PasswordHasher service = new PasswordHasher();

    @Test
    void doesNotUseMd5OutputLength() throws Exception {
        assertThat(service.hash("correct-horse")).hasSizeGreaterThanOrEqualTo(64);
    }
}
