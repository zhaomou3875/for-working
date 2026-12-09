package com.example.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class JwtSecretProviderBusinessTest {

    private static final String CONFIGURED_SECRET = "test-secret-value-1234567890";

    private AnnotationConfigApplicationContext context;

    @BeforeEach
    void setUp() {
        System.setProperty("app.jwt.secret", CONFIGURED_SECRET);
        context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources().addFirst(
                new MapPropertySource("test-properties", Map.of("app.jwt.secret", CONFIGURED_SECRET)));
        context.register(JwtSecretProvider.class);
        context.refresh();
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("app.jwt.secret");
        if (context != null) {
            context.close();
        }
    }

    @Test
    void providesConfiguredSecret() {
        String secret = context.getBean(JwtSecretProvider.class).getSecret();
        assertThat(secret).isNotBlank();
        assertThat(secret.length()).isGreaterThanOrEqualTo(16);
    }
}
