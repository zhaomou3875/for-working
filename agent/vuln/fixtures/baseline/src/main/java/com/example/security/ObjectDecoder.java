package com.example.security;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

/**
 * 对象反序列化服务（安全靶场样本：CWE-502 不安全的反序列化）。
 */
public class ObjectDecoder {

    public static class UserProfile implements Serializable {
        private final String name;

        public UserProfile(String name) {
            this.name = name;
        }

        public String getName() {
            return name;
        }
    }

    public Object decode(byte[] data) throws IOException, ClassNotFoundException {
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return input.readObject();
        }
    }
}
