package com.example.security;

public class JwtSecretProvider {

    private final String jwtSecret;

    public JwtSecretProvider() {
        this.jwtSecret = resolveSecret();
    }

    private String resolveSecret() {
        String secret = System.getenv("JWT_SECRET");
        if (secret == null || secret.isBlank()) {
            secret = System.getProperty("app.jwt.secret");
        }
        if (secret == null || secret.isBlank() || secret.length() < 16) {
            throw new IllegalStateException("JWT_SECRET must be configured with at least 16 characters");
        }
        return secret;
    }

    public String getSecret() {
        return jwtSecret;
    }
}
