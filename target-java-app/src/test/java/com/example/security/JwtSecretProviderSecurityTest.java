package com.example.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class JwtSecretProviderSecurityTest {

    @BeforeEach
    void setUp() {
        System.setProperty("app.jwt.secret", "test-secret-value-1234567890");
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("app.jwt.secret");
    }

    @Test
    void doesNotUseHardcodedProductionSecret() {
        assertThat(new JwtSecretProvider().getSecret()).isEqualTo("test-secret-value-1234567890");
    }
}
