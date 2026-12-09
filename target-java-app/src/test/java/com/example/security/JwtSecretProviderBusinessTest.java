package com.example.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JwtSecretProviderBusinessTest {

    @BeforeEach
    void setUp() {
        System.setProperty("app.jwt.secret", "test-secret-value-1234567890");
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("app.jwt.secret");
    }

    @Test
    void providesConfiguredSecret() {
        String secret = new JwtSecretProvider().getSecret();
        assertThat(secret).isNotBlank();
        assertThat(secret.length()).isGreaterThanOrEqualTo(16);
    }
}
