package com.example.billing.dto;

import java.math.BigDecimal;

/**
 * 订单响应 DTO，返回计价后的核心字段。
 */
public class OrderResponse {

    private final String orderId;
    private final String customerId;
    private final BigDecimal finalTotal;
    private final String status;

    public OrderResponse(String orderId, String customerId, BigDecimal finalTotal, String status) {
        this.orderId = orderId;
        this.customerId = customerId;
        this.finalTotal = finalTotal;
        this.status = status;
    }

    public String getOrderId() {
        return orderId;
    }

    public String getCustomerId() {
        return customerId;
    }

    public BigDecimal getFinalTotal() {
        return finalTotal;
    }

    public String getStatus() {
        return status;
    }
}
