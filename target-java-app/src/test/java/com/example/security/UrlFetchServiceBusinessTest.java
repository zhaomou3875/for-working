package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

class UrlFetchServiceBusinessTest {

    private UrlFetchService service;

    @BeforeEach
    void setUp() {
        service = new UrlFetchService();
    }

    @Test
    void acceptsPublicHttpsTarget() throws Exception {
        URI uri = service.validateTarget("https://93.184.216.34/api/data");
        assertThat(uri.getHost()).isEqualTo("93.184.216.34");
    }

    @Test
    void acceptsPublicHttpTarget() throws Exception {
        URI uri = service.validateTarget("http://8.8.8.8/ping");
        assertThat(uri.getScheme()).isEqualTo("http");
    }
}
