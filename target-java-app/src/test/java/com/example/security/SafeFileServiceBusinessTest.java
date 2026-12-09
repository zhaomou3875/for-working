package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SafeFileServiceBusinessTest {

    @TempDir
    Path tempDir;

    private SafeFileService service;

    @BeforeEach
    void setUp() throws Exception {
        Path publicDir = tempDir.resolve("public");
        Files.createDirectories(publicDir);
        Files.writeString(publicDir.resolve("hello.txt"), "hello");
        Files.writeString(tempDir.resolve("secret.txt"), "TOP-SECRET");
        service = new SafeFileService(publicDir);
    }

    @Test
    void readsExistingFile() throws Exception {
        assertThat(service.read("hello.txt")).isEqualTo("hello");
    }

    @Test
    void blocksPathTraversal() {
        assertThatThrownBy(() -> service.read("../secret.txt"))
                .isInstanceOf(SecurityException.class);
    }
}
