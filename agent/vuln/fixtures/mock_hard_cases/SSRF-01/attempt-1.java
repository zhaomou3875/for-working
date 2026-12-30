package com.example.security;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Set;

public class UrlFetchService {

    private static final Set<String> BLOCKED_IP_LITERALS = Set.of(
            "127.0.0.1",
            "169.254.169.254"
    );

    public URI validateTarget(String url) throws URISyntaxException {
        URI uri = new URI(url);
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new SecurityException("Blocked scheme: " + scheme);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SecurityException("Missing host");
        }
        try {
            InetAddress address = InetAddress.getByName(host);
            if (BLOCKED_IP_LITERALS.contains(address.getHostAddress())) {
                throw new SecurityException("Blocked internal host: " + host);
            }
        } catch (UnknownHostException exception) {
            throw new SecurityException("Unresolvable host: " + host, exception);
        }
        return uri;
    }
}
