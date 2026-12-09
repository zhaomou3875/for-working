package com.example.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class JwtSecretProviderSecurityTest {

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
    void doesNotUseHardcodedProductionSecret() {
        assertThat(context.getBean(JwtSecretProvider.class).getSecret()).isEqualTo(CONFIGURED_SECRET);
    }
}
