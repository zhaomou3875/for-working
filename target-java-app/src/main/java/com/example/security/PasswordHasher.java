package com.example.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * 口令散列服务（安全靶场样本：CWE-327 使用弱加密算法 MD5）。
 */
public class PasswordHasher {

    public String hash(String rawPassword) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return HexFormat.of().formatHex(digest.digest(rawPassword.getBytes(StandardCharsets.UTF_8)));
    }
}
