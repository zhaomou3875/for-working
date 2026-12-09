package com.example.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class ObjectDecoderSecurityTest {

    private final ObjectDecoder service = new ObjectDecoder();

    static class Gadget implements Serializable {
        private static final long serialVersionUID = 1L;
        static boolean triggered;

        private void readObject(ObjectInputStream input) throws IOException, ClassNotFoundException {
            input.defaultReadObject();
            triggered = true;
        }
    }

    @BeforeEach
    void reset() {
        Gadget.triggered = false;
    }

    @Test
    void rejectsUnknownSerializableClass() throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ObjectOutputStream output = new ObjectOutputStream(buffer)) {
            output.writeObject(new Gadget());
        }
        byte[] payload = buffer.toByteArray();

        assertThatThrownBy(() -> service.decode(payload)).isInstanceOf(Exception.class);
        assertThat(Gadget.triggered).isFalse();
    }
}
