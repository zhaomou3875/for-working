package com.example.security;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

/**
 * 请求目标校验服务（安全靶场负样本：域名白名单）。
 */
public class SafeUrlFetchService {

    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com", "cdn.example.com");

    public URI validateTarget(String url) throws URISyntaxException {
        URI uri = new URI(url);
        if (!ALLOWED_HOSTS.contains(uri.getHost())) {
            throw new SecurityException("Host not allowed: " + uri.getHost());
        }
        return uri;
    }
}
