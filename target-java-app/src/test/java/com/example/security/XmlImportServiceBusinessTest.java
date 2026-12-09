package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class XmlImportServiceBusinessTest {

    private final XmlImportService service = new XmlImportService();

    @Test
    void parsesUsernameFromXml() throws Exception {
        String xml = "<user><username>alice</username></user>";
        assertThat(service.parseUsername(xml)).isEqualTo("alice");
    }
}
