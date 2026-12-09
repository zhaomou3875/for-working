package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SafeCommentRendererBusinessTest {

    private final SafeCommentRenderer service = new SafeCommentRenderer();

    @Test
    void rendersAndEscapesComment() {
        assertThat(service.render("hello")).contains("hello");
        assertThat(service.render("<script>alert(1)</script>")).contains("&lt;script&gt;");
    }
}
