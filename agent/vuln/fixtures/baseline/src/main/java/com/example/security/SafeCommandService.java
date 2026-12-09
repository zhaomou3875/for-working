package com.example.security;

import java.util.List;
import java.util.Set;

/**
 * 主机诊断服务（安全靶场负样本：主机名白名单 + 参数化命令）。
 */
public class SafeCommandService {

    private static final Set<String> ALLOWED_HOSTS = Set.of("example.com", "localhost");

    public List<String> buildCommand(String host) {
        if (!ALLOWED_HOSTS.contains(host)) {
            throw new IllegalArgumentException("Host not allowed: " + host);
        }
        return List.of("ping", "-c", "1", host);
    }
}
