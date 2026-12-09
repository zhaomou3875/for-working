package com.example.billing.controller;

import com.example.billing.dto.CreateOrderRequest;
import com.example.billing.dto.OrderResponse;
import com.example.billing.service.OrderApplicationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.math.BigDecimal;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(OrderController.class)
public class OrderControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockBean
    private OrderApplicationService orderService;

    @Test
    void testCreateOrderReturns201() throws Exception {
        OrderResponse resp = new OrderResponse("ORD-9999", "CUST-9", new BigDecimal("108.00"), "CREATED");
        when(orderService.createOrder(any(CreateOrderRequest.class))).thenReturn(resp);

        CreateOrderRequest req = new CreateOrderRequest("CUST-9", new BigDecimal("100.00"), 1, false);
        mockMvc.perform(post("/api/orders")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.orderId").value("ORD-9999"))
                .andExpect(jsonPath("$.status").value("CREATED"));
    }

    @Test
    void testCreateOrderValidationFailureReturns400() throws Exception {
        CreateOrderRequest invalidReq = new CreateOrderRequest("", new BigDecimal("-5.00"), 0, false);
        mockMvc.perform(post("/api/orders")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidReq)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void testGetOrderFoundAndNotFound() throws Exception {
        OrderResponse resp = new OrderResponse("ORD-1111", "CUST-1", new BigDecimal("54.00"), "CREATED");
        when(orderService.getOrder("ORD-1111")).thenReturn(Optional.of(resp));
        when(orderService.getOrder("MISSING")).thenReturn(Optional.empty());

        mockMvc.perform(get("/api/orders/ORD-1111"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.customerId").value("CUST-1"));

        mockMvc.perform(get("/api/orders/MISSING"))
                .andExpect(status().isNotFound());
    }
}
