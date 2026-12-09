package com.example.security;

import java.util.Map;

/**
 * 订单访问服务（安全靶场样本：CWE-284 越权访问 / IDOR）。
 */
public class OrderAccessService {

    private final Map<String, String> orderOwners = Map.of(
            "ORD-1", "alice",
            "ORD-2", "bob");

    public String getOrder(String requester, String orderId) {
        if (!orderOwners.containsKey(orderId)) {
            throw new IllegalArgumentException("Order not found: " + orderId);
        }
        return "Order " + orderId + " belongs to " + orderOwners.get(orderId);
    }
}
