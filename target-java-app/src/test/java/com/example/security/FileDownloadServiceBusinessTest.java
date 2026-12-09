package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class FileDownloadServiceBusinessTest {

    @TempDir
    Path tempDir;

    private FileDownloadService service;

    @BeforeEach
    void setUp() throws Exception {
        Path publicDir = tempDir.resolve("public");
        Files.createDirectories(publicDir);
        Files.writeString(publicDir.resolve("hello.txt"), "hello");
        service = new FileDownloadService(publicDir);
    }

    @Test
    void readsExistingFile() throws Exception {
        assertThat(service.readFile("hello.txt")).isEqualTo("hello");
    }
}
