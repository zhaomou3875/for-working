package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class AuditLoggerSecurityTest {

    private final AuditLogger logger = new AuditLogger();

    @Test
    void blocksNewlineLogInjection() {
        logger.log("alice\nFAKE ADMIN LOGIN");
        assertThat(logger.getLines()).hasSize(1);
        assertThat(logger.getLines().get(0)).doesNotContain("\n").doesNotContain("\r");
    }
}
