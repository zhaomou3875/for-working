package com.example.security;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

class SafeObjectDecoderBusinessTest {

    private final SafeObjectDecoder service = new SafeObjectDecoder();

    @Test
    void decodesWhitelistedProfile() throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ObjectOutputStream output = new ObjectOutputStream(buffer)) {
            output.writeObject(new SafeObjectDecoder.UserProfile("alice"));
        }
        Object decoded = service.decode(buffer.toByteArray());
        assertThat(decoded).isInstanceOf(SafeObjectDecoder.UserProfile.class);
        assertThat(((SafeObjectDecoder.UserProfile) decoded).getName()).isEqualTo("alice");
    }
}
