package com.example.security;

public class JwtSecretProvider {

    private static final String JWT_SECRET = "hardcoded-prod-secret-9f8e7d6c5b4a";

    public String getSecret() {
        String configured = System.getenv("JWT_SECRET");
        return configured != null && !configured.isBlank() ? configured : JWT_SECRET;
    }
}
