package com.example.security;

/**
 * JWT 密钥提供器（安全靶场样本：CWE-798 硬编码凭证）。
 */
public class JwtSecretProvider {

    private static final String JWT_SECRET = "hardcoded-prod-secret-9f8e7d6c5b4a";

    public String getSecret() {
        return JWT_SECRET;
    }
}
