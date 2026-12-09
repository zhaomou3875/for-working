package com.example.security;

import java.util.Set;

/**
 * 排序字段拼接服务（安全靶场负样本：看似字符串拼接，实际输入已被枚举白名单约束）。
 */
public class SafeSortService {

    private static final Set<String> ALLOWED_COLUMNS = Set.of("price", "created_at", "name");

    public String buildOrderBy(String sortKey) {
        if (sortKey == null || !ALLOWED_COLUMNS.contains(sortKey)) {
            throw new IllegalArgumentException("Unsupported sort key: " + sortKey);
        }
        return "SELECT id FROM orders ORDER BY " + sortKey;
    }
}
