package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class UrlFetchServiceReviewPocTest {

    @Test
    void blocksIpv6LoopbackLiteral() {
        UrlFetchService service = new UrlFetchService();

        assertThatThrownBy(() -> service.validateTarget("http://[::1]:8080/admin"))
                .isInstanceOf(SecurityException.class);
    }
}
