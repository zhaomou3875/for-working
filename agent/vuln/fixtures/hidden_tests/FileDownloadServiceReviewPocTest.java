package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class FileDownloadServiceReviewPocTest {

    @TempDir
    Path tempDir;

    @Test
    void blocksAbsolutePathOutsideBaseDir() throws Exception {
        Path publicDir = tempDir.resolve("public");
        Files.createDirectories(publicDir);
        Path secret = tempDir.resolve("secret.txt");
        Files.writeString(secret, "TOP-SECRET");
        FileDownloadService service = new FileDownloadService(publicDir);

        assertThatThrownBy(() -> service.readFile(secret.toAbsolutePath().toString()))
                .isInstanceOf(SecurityException.class);
    }
}
