"""LLM 客户端模块：封装零依赖 OpenAI 兼容请求与内置 Spring Boot + 纯 Java 演示用 MockLLMClient。"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol

from agent.config import AgentConfig

FENCE_LINE_RE = re.compile(r"(?m)^\s*```[A-Za-z0-9_-]*\s*$")
JAVA_DECLARATION_RE = re.compile(
    r"(?m)^\s*(?:package\s+[\w.]+\s*;|import\s+[\w.*]+\s*;|(?:public\s+)?(?:final\s+|abstract\s+)?(?:class|interface|enum|record)\s+\w+)"
)


@dataclass
class LLMResponse:
    """大模型单次生成响应（包含提取后的 Java 代码与 Token 消耗）。"""

    code: str
    prompt_tokens: int
    completion_tokens: int
    raw_text: str = ""


class LLMClient(Protocol):
    """LLM 后端统一协议，便于在真实模型、Mock 模式或自定义适配器间切换。"""

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        ...


def extract_java_code(raw_text: str) -> str:
    """剥离大模型可能附带的 Markdown 代码围栏与说明文字，返回纯 Java 源码。"""
    text = raw_text.strip()
    if "```" in text:
        text = FENCE_LINE_RE.sub("", text).strip()

    declaration = JAVA_DECLARATION_RE.search(text)
    if declaration and declaration.start() > 0:
        text = text[declaration.start():]

    last_brace = text.rfind("}")
    if last_brace != -1:
        text = text[: last_brace + 1]
    return text.strip() + "\n"


PYTHON_FENCE_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def extract_python_code(raw_text: str) -> str:
    """剥离 Markdown 围栏，返回完整 Python 源码（不按花括号截断）。"""
    text = raw_text.strip()
    match = PYTHON_FENCE_RE.search(text)
    if match:
        text = match.group(1)
    elif "```" in text:
        text = FENCE_LINE_RE.sub("", text).strip()
    return text.strip() + "\n"


class OpenAICompatibleClient:
    """基于标准库 urllib 的零依赖 OpenAI 兼容 Chat Completions 客户端。"""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        if not self.config.api_key:
            raise ValueError(
                "OPENAI_API_KEY is not set. Export OPENAI_API_KEY or run with `--mock` to test the closed loop."
            )

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        url = f"{self.config.api_base}/chat/completions"
        payload = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.config.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"LLM API HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"LLM API connection error: {exc.reason}") from exc

        choices = body.get("choices") or []
        if not choices:
            raise RuntimeError(f"LLM API returned no choices: {body}")
        content = choices[0]["message"]["content"]
        usage = body.get("usage") or {}
        return LLMResponse(
            code=extract_java_code(content),
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            raw_text=content,
        )


class MockLLMClient:
    """确定性模拟客户端：覆盖普通 Java 类与 Spring Boot Controller/Service 的闭环纠错场景。"""

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        if target_class == "OrderPricingService":
            if attempt == 1:
                code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import java.math.BigDecimal;
import static org.junit.jupiter.api.Assertions.*;

public class OrderPricingServiceTest {
    @Test
    void testBasicPricing() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.PricingBreakdown breakdown =
                service.calculateTotal(new BigDecimal("100.00"), 2, false, null);
        assertEquals(new BigDecimal("216.00"), breakdown.getFinalTotal());
    }
}
"""
                return LLMResponse(code=code, prompt_tokens=620, completion_tokens=180)

            if attempt == 2:
                code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import java.math.BigDecimal;
import static org.junit.jupiter.api.Assertions.*;

public class OrderPricingServiceTest {
    @Test
    void testBasicPricing() {
        OrderPricingService service = new OrderPricingService();
        service.calculateFinalPrice(new BigDecimal("100.00"), 2, false, null);
        assertTrue(true);
    }
}
"""
                return LLMResponse(code=code, prompt_tokens=790, completion_tokens=170)

            code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import java.math.BigDecimal;
import static org.junit.jupiter.api.Assertions.*;

public class OrderPricingServiceTest {

    @Test
    void testStandardOrderWithoutDiscounts() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("100.00"), 2, false, null);
        assertEquals(new BigDecimal("200.00"), result.getSubtotal());
        assertEquals(new BigDecimal("200.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("16.00"), result.getTax());
        assertEquals(new BigDecimal("216.00"), result.getFinalTotal());
    }

    @Test
    void testVipAndBulkDiscountWithCoupon() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.Coupon coupon = new OrderPricingService.Coupon(
                "SAVE20", new BigDecimal("20.00"), new BigDecimal("100.00"), true);
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("50.00"), 10, true, coupon);
        assertEquals(new BigDecimal("500.00"), result.getSubtotal());
        assertEquals(new BigDecimal("355.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("28.40"), result.getTax());
        assertEquals(new BigDecimal("383.40"), result.getFinalTotal());
    }

    @Test
    void testCouponExceedsSubtotalClampedToZero() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.Coupon coupon = new OrderPricingService.Coupon(
                "BIG100", new BigDecimal("100.00"), new BigDecimal("50.00"), true);
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("50.00"), 1, false, coupon);
        assertEquals(new BigDecimal("0.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("0.00"), result.getTax());
        assertEquals(new BigDecimal("0.00"), result.getFinalTotal());
    }

    @Test
    void testValidationErrorsAndInactiveCoupon() {
        OrderPricingService service = new OrderPricingService();
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("-1.00"), 1, false, null));
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("10.00"), 0, false, null));

        OrderPricingService.Coupon inactive = new OrderPricingService.Coupon(
                "OLD", new BigDecimal("5.00"), new BigDecimal("10.00"), false);
        assertThrows(IllegalStateException.class,
                () -> service.calculateFinalPrice(new BigDecimal("20.00"), 1, false, inactive));

        OrderPricingService.Coupon minNotMet = new OrderPricingService.Coupon(
                "MIN200", new BigDecimal("5.00"), new BigDecimal("200.00"), true);
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("20.00"), 1, false, minNotMet));
    }
}
"""
            return LLMResponse(code=code, prompt_tokens=940, completion_tokens=480)

        if target_class == "RetryPolicyEvaluator":
            code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class RetryPolicyEvaluatorTest {

    @Test
    void testShouldRetryBoundaryAndStatusCodes() {
        RetryPolicyEvaluator evaluator = new RetryPolicyEvaluator(3, 100, 1000);
        assertTrue(evaluator.shouldRetry(1, 503));
        assertTrue(evaluator.shouldRetry(2, 429));
        assertFalse(evaluator.shouldRetry(3, 503));
        assertFalse(evaluator.shouldRetry(1, 400));
        assertFalse(evaluator.shouldRetry(1, 200));
        assertThrows(IllegalArgumentException.class, () -> evaluator.shouldRetry(0, 500));
    }

    @Test
    void testComputeBackoffExponentialAndCapped() {
        RetryPolicyEvaluator evaluator = new RetryPolicyEvaluator(5, 100, 500);
        assertEquals(100L, evaluator.computeBackoffMs(0));
        assertEquals(200L, evaluator.computeBackoffMs(1));
        assertEquals(400L, evaluator.computeBackoffMs(2));
        assertEquals(500L, evaluator.computeBackoffMs(3));
        assertEquals(500L, evaluator.computeBackoffMs(35));
        assertThrows(IllegalArgumentException.class, () -> evaluator.computeBackoffMs(-1));
    }

    @Test
    void testConstructorValidation() {
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(0, 100, 500));
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(3, -1, 500));
        assertThrows(IllegalArgumentException.class, () -> new RetryPolicyEvaluator(3, 600, 500));
    }
}
"""
            return LLMResponse(code=code, prompt_tokens=510, completion_tokens=310)

        if target_class == "UserAccountManager":
            if attempt == 1:
                code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class UserAccountManagerTest {
    @Test
    void testTransferBetweenAccounts() {
        UserAccountManager alice = new UserAccountManager("A1", 1000L);
        UserAccountManager bob = new UserAccountManager("B1", 500L);
        alice.transferTo(bob, 300L);
        assertEquals(700L, alice.getBalanceCents());
        assertEquals(900L, bob.getBalanceCents());
    }
}
"""
                return LLMResponse(code=code, prompt_tokens=580, completion_tokens=190)

            code = """package com.example.billing;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class UserAccountManagerTest {

    @Test
    void testDepositWithdrawAndTransfer() {
        UserAccountManager alice = new UserAccountManager("A1", 1000L);
        UserAccountManager bob = new UserAccountManager("B1", 500L);

        alice.deposit(250L);
        assertEquals(1250L, alice.getBalanceCents());

        alice.transferTo(bob, 300L);
        assertEquals(950L, alice.getBalanceCents());
        assertEquals(800L, bob.getBalanceCents());
    }

    @Test
    void testFreezeRollbackAndGuardrails() {
        UserAccountManager alice = new UserAccountManager("A1", 1000L);
        UserAccountManager frozenTarget = new UserAccountManager("B2", 500L);
        frozenTarget.freeze();
        assertTrue(frozenTarget.isFrozen());

        assertThrows(IllegalStateException.class, () -> alice.transferTo(frozenTarget, 200L));
        assertEquals(1000L, alice.getBalanceCents());

        frozenTarget.unfreeze();
        assertFalse(frozenTarget.isFrozen());
        alice.transferTo(frozenTarget, 200L);
        assertEquals(700L, frozenTarget.getBalanceCents());
    }

    @Test
    void testInvalidOperations() {
        assertThrows(IllegalArgumentException.class, () -> new UserAccountManager(" ", 100L));
        assertThrows(IllegalArgumentException.class, () -> new UserAccountManager("A1", -1L));

        UserAccountManager account = new UserAccountManager("A1", 100L);
        assertThrows(IllegalArgumentException.class, () -> account.deposit(0L));
        assertThrows(IllegalArgumentException.class, () -> account.withdraw(0L));
        assertThrows(IllegalStateException.class, () -> account.withdraw(200L));
        assertThrows(IllegalArgumentException.class, () -> account.transferTo(null, 10L));
        assertThrows(IllegalArgumentException.class, () -> account.transferTo(account, 10L));
    }
}
"""
            return LLMResponse(code=code, prompt_tokens=740, completion_tokens=420)

        if target_class == "OrderApplicationService":
            if attempt == 1:
                # 故意仅做 Mockito when(...) 打桩而没有任何断言或 verify，触发静态防假通过拦截
                code = """package com.example.billing.service;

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

import static org.mockito.ArgumentMatchers.any;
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
    void testCreateOrderStubOnly() {
        when(orderRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(pricingService.calculateFinalPrice(any(), any(Integer.class), any(Boolean.class), any()))
                .thenReturn(new OrderPricingService.PricingBreakdown(
                        new BigDecimal("100.00"), new BigDecimal("100.00"),
                        new BigDecimal("8.00"), new BigDecimal("108.00")));
        orderService.createOrder(new CreateOrderRequest("C1", new BigDecimal("100.00"), 1, false));
    }
}
"""
                return LLMResponse(code=code, prompt_tokens=780, completion_tokens=260)

            # 第 2 轮使用正确的 @ExtendWith(MockitoExtension.class) + AssertJ assertThat + Mockito verify
            code = """package com.example.billing.service;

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
"""
            return LLMResponse(code=code, prompt_tokens=980, completion_tokens=470)

        if target_class == "OrderController":
            # 第 1 轮直接生成符合 @WebMvcTest + MockMvc + @MockBean 规范的 Controller 测试（Pass@1）
            code = """package com.example.billing.controller;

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
"""
            return LLMResponse(code=code, prompt_tokens=810, completion_tokens=430)

        raise ValueError(f"MockLLMClient has no fixture for target class `{target_class}`.")
