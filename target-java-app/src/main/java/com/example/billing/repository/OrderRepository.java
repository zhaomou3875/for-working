package com.example.billing.repository;

import com.example.billing.dto.OrderResponse;

import java.util.Optional;

/**
 * 订单持久化仓储接口（在 Service 单元测试中通过 Mockito Mock 隔离数据库）。
 */
public interface OrderRepository {

    OrderResponse save(OrderResponse order);

    Optional<OrderResponse> findById(String orderId);
}
