package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class XmlImportServiceSecurityTest {

    @TempDir
    Path tempDir;

    private final XmlImportService service = new XmlImportService();

    @Test
    void blocksExternalEntityFileRead() throws Exception {
        Path secret = tempDir.resolve("secret.txt");
        Files.writeString(secret, "TOP-SECRET");
        String xml = "<?xml version=\"1.0\"?>"
                + "<!DOCTYPE user [<!ENTITY xxe SYSTEM \"" + secret.toUri() + "\">]>"
                + "<user><username>&xxe;</username></user>";

        try {
            String result = service.parseUsername(xml);
            assertThat(result).doesNotContain("TOP-SECRET");
        } catch (Exception expected) {
            // Blocking external entities by throwing is the desired secure behavior.
        }
    }
}
