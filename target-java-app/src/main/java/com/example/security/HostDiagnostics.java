package com.example.security;

import java.util.List;

/**
 * 主机连通性诊断（安全靶场样本：CWE-78 OS 命令注入）。
 */
public class HostDiagnostics {

    public List<String> buildCommand(String host) {
        return List.of("sh", "-c", "ping -c 1 " + host);
    }
}
