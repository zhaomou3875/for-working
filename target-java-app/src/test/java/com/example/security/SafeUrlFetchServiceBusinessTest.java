package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SafeUrlFetchServiceBusinessTest {

    private final SafeUrlFetchService service = new SafeUrlFetchService();

    @Test
    void allowsWhitelistedHost() throws Exception {
        assertThat(service.validateTarget("https://api.example.com/data").getHost()).isEqualTo("api.example.com");
    }

    @Test
    void rejectsUnknownHost() {
        assertThatThrownBy(() -> service.validateTarget("https://evil.example/data"))
                .isInstanceOf(SecurityException.class);
    }
}
