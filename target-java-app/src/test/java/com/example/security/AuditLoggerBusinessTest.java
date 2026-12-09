package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuditLoggerBusinessTest {

    private final AuditLogger logger = new AuditLogger();

    @Test
    void writesLoginAuditLine() {
        logger.log("alice");
        assertThat(logger.getLines()).hasSize(1);
        assertThat(logger.getLines().get(0)).contains("alice");
    }
}
