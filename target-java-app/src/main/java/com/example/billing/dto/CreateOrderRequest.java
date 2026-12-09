package com.example.billing.dto;

import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.math.BigDecimal;

/**
 * 创建订单请求 DTO，配合 Spring Validation 做接口入参边界校验。
 */
public class CreateOrderRequest {

    @NotBlank(message = "customerId must not be blank")
    private String customerId;

    @NotNull(message = "unitPrice is required")
    @DecimalMin(value = "0.00", message = "unitPrice must be non-negative")
    private BigDecimal unitPrice;

    @Min(value = 1, message = "quantity must be at least 1")
    private int quantity;

    private boolean vip;

    public CreateOrderRequest() {
    }

    public CreateOrderRequest(String customerId, BigDecimal unitPrice, int quantity, boolean vip) {
        this.customerId = customerId;
        this.unitPrice = unitPrice;
        this.quantity = quantity;
        this.vip = vip;
    }

    public String getCustomerId() {
        return customerId;
    }

    public void setCustomerId(String customerId) {
        this.customerId = customerId;
    }

    public BigDecimal getUnitPrice() {
        return unitPrice;
    }

    public void setUnitPrice(BigDecimal unitPrice) {
        this.unitPrice = unitPrice;
    }

    public int getQuantity() {
        return quantity;
    }

    public void setQuantity(int quantity) {
        this.quantity = quantity;
    }

    public boolean isVip() {
        return vip;
    }

    public void setVip(boolean vip) {
        this.vip = vip;
    }
}
