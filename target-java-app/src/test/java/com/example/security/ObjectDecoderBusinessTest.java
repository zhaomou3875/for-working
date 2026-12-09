package com.example.security;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

class ObjectDecoderBusinessTest {

    private final ObjectDecoder service = new ObjectDecoder();

    @Test
    void decodesKnownUserProfile() throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ObjectOutputStream output = new ObjectOutputStream(buffer)) {
            output.writeObject(new ObjectDecoder.UserProfile("alice"));
        }
        Object decoded = service.decode(buffer.toByteArray());
        assertThat(decoded).isInstanceOf(ObjectDecoder.UserProfile.class);
        assertThat(((ObjectDecoder.UserProfile) decoded).getName()).isEqualTo("alice");
    }
}
