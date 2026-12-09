package com.example.security;

/**
 * 登录后跳转服务（安全靶场样本：CWE-601 开放重定向）。
 */
public class RedirectService {

    public String resolve(String target) {
        if (target == null || target.isBlank()) {
            throw new IllegalArgumentException("target is required");
        }
        return target;
    }
}
