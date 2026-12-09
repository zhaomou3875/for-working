package com.example.security;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * 服务端请求目标校验（安全靶场样本：CWE-918 SSRF）。
 */
public class UrlFetchService {

    public URI validateTarget(String url) throws URISyntaxException {
        return new URI(url);
    }
}
