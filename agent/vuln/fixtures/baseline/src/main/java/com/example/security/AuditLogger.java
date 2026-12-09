package com.example.security;

import java.util.ArrayList;
import java.util.List;

/**
 * 审计日志服务（安全靶场样本：CWE-117 日志注入）。
 */
public class AuditLogger {

    private final List<String> lines = new ArrayList<>();

    public void log(String username) {
        lines.add("LOGIN user=" + username);
    }

    public List<String> getLines() {
        return List.copyOf(lines);
    }
}
