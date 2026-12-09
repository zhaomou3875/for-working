package com.example.billing.service;

import com.example.billing.OrderPricingService;
import com.example.billing.dto.CreateOrderRequest;
import com.example.billing.dto.OrderResponse;
import com.example.billing.repository.OrderRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigDecimal;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
public class OrderApplicationServiceTest {

    @Mock
    private OrderRepository orderRepository;

    @Mock
    private OrderPricingService pricingService;

    @InjectMocks
    private OrderApplicationService orderService;

    @Test
    void testCreateOrderSuccess() {
        when(pricingService.calculateFinalPrice(
                eq(new BigDecimal("100.00")), eq(2), eq(true), isNull()))
                .thenReturn(new OrderPricingService.PricingBreakdown(
                        new BigDecimal("200.00"),
                        new BigDecimal("170.00"),
                        new BigDecimal("13.60"),
                        new BigDecimal("183.60")));
        when(orderRepository.save(any(OrderResponse.class))).thenAnswer(inv -> inv.getArgument(0));

        OrderResponse response = orderService.createOrder(
                new CreateOrderRequest("CUST-1", new BigDecimal("100.00"), 2, true));

        assertThat(response.getOrderId()).startsWith("ORD-");
        assertThat(response.getCustomerId()).isEqualTo("CUST-1");
        assertThat(response.getFinalTotal()).isEqualByComparingTo("183.60");
        assertThat(response.getStatus()).isEqualTo("CREATED");
        verify(orderRepository).save(any(OrderResponse.class));
    }

    @Test
    void testCreateOrderRejectsBlankCustomer() {
        assertThatThrownBy(() -> orderService.createOrder(
                new CreateOrderRequest("  ", new BigDecimal("10.00"), 1, false)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> orderService.createOrder(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void testGetOrderFoundAndValidation() {
        OrderResponse saved = new OrderResponse("ORD-1234", "CUST-1", new BigDecimal("50.00"), "CREATED");
        when(orderRepository.findById("ORD-1234")).thenReturn(Optional.of(saved));

        Optional<OrderResponse> found = orderService.getOrder("ORD-1234");
        assertThat(found).isPresent();
        assertThat(found.get().getOrderId()).isEqualTo("ORD-1234");
        verify(orderRepository).findById("ORD-1234");

        assertThatThrownBy(() -> orderService.getOrder(" "))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
