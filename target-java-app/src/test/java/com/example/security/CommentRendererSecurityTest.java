package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class CommentRendererSecurityTest {

    private final CommentRenderer service = new CommentRenderer();

    @Test
    void escapesScriptTag() {
        String rendered = service.render("<script>alert(1)</script>");
        assertThat(rendered).doesNotContain("<script>").doesNotContain("</script>");
        assertThat(rendered).contains("&lt;script&gt;");
    }
}
