package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordHasherBusinessTest {

    private final PasswordHasher service = new PasswordHasher();

    @Test
    void hashIsStableAndNonBlank() throws Exception {
        String first = service.hash("correct-horse");
        String second = service.hash("correct-horse");
        assertThat(first).isNotBlank().isEqualTo(second);
    }
}
