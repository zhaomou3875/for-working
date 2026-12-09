package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CommentRendererBusinessTest {

    private final CommentRenderer service = new CommentRenderer();

    @Test
    void rendersPlainComment() {
        assertThat(service.render("hello")).contains("hello").startsWith("<div");
    }
}
