package com.example.security;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serializable;

/**
 * 对象反序列化服务（安全靶场负样本：ObjectInputFilter 类白名单）。
 */
public class SafeObjectDecoder {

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
        ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
                "com.example.security.SafeObjectDecoder$UserProfile;!*");
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(data))) {
            input.setObjectInputFilter(filter);
            return input.readObject();
        }
    }
}
