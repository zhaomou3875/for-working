package com.example.billing.service;

import com.example.billing.OrderPricingService;
import com.example.billing.dto.*;
import com.example.billing.repository.OrderRepository;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Boot 订单应用服务：编排计价领域服务与仓储持久化，适合用 Mockito 进行无容器单元测试。
 */
@Service
public class OrderApplicationService {

    private final OrderRepository orderRepository;
    private final OrderPricingService pricingService;

    public OrderApplicationService(OrderRepository orderRepository, OrderPricingService pricingService) {
        this.orderRepository = orderRepository;
        this.pricingService = pricingService;
    }

    /** 创建订单并落库，返回持久化后的订单响应。 */
    public OrderResponse createOrder(CreateOrderRequest request) {
        if (request == null || request.getCustomerId() == null || request.getCustomerId().isBlank()) {
            throw new IllegalArgumentException("customerId must not be blank");
        }
        OrderPricingService.PricingBreakdown breakdown = pricingService.calculateFinalPrice(
                request.getUnitPrice(),
                request.getQuantity(),
                request.isVip(),
                null
        );
        String orderId = "ORD-" + UUID.randomUUID().toString().substring(0, 8);
        OrderResponse toSave = new OrderResponse(
                orderId,
                request.getCustomerId(),
                breakdown.getFinalTotal(),
                "CREATED"
        );
        return orderRepository.save(toSave);
    }

    /** 按订单号查询订单，空值或空白编号直接拒绝。 */
    public Optional<OrderResponse> getOrder(String orderId) {
        if (orderId == null || orderId.isBlank()) {
            throw new IllegalArgumentException("orderId must not be blank");
        }
        return orderRepository.findById(orderId);
    }
}
