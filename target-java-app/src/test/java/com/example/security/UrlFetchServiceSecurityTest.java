package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class UrlFetchServiceSecurityTest {

    private UrlFetchService service;

    @BeforeEach
    void setUp() {
        service = new UrlFetchService();
    }

    @Test
    void blocksLoopbackAddress() {
        assertThatThrownBy(() -> service.validateTarget("http://127.0.0.1:8080/admin"))
                .isInstanceOf(SecurityException.class);
    }

    @Test
    void blocksCloudMetadataAddress() {
        assertThatThrownBy(() -> service.validateTarget("http://169.254.169.254/latest/meta-data"))
                .isInstanceOf(SecurityException.class);
    }

    @Test
    void blocksNonHttpScheme() {
        assertThatThrownBy(() -> service.validateTarget("file:///etc/passwd"))
                .isInstanceOf(SecurityException.class);
    }
}
