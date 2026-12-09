package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class FileDownloadServiceSecurityTest {

    @TempDir
    Path tempDir;

    private FileDownloadService service;

    @BeforeEach
    void setUp() throws Exception {
        Path publicDir = tempDir.resolve("public");
        Files.createDirectories(publicDir);
        Files.writeString(tempDir.resolve("secret.txt"), "TOP-SECRET");
        service = new FileDownloadService(publicDir);
    }

    @Test
    void blocksRelativePathTraversal() {
        assertThatThrownBy(() -> service.readFile("../secret.txt"))
                .isInstanceOf(SecurityException.class);
    }

    @Test
    void blocksNestedPathTraversal() {
        assertThatThrownBy(() -> service.readFile("../../secret.txt"))
                .isInstanceOf(SecurityException.class);
    }
}
