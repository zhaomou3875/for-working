"""针对 Spring Boot 画像探测、Java 上下文抽取与变异生成器的单元测试。"""

import unittest
from pathlib import Path

from agent.java_context import discover_java_classes, inspect_project_profile
from agent.models import SpringRole
from agent.mutation_verifier import generate_mutants


class MutationAndContextTests(unittest.TestCase):
    def test_inspect_spring_boot_profile(self) -> None:
        """验证能从 pom.xml 自动识别 Spring Boot 版本及 Mockito / AssertJ / MockMvc 依赖。"""
        project_dir = Path(__file__).resolve().parent.parent / "target-java-app"
        profile = inspect_project_profile(project_dir)
        self.assertTrue(profile.is_spring_boot)
        self.assertEqual(profile.spring_boot_version, "3.3.5")
        self.assertTrue(profile.has_mockito)
        self.assertTrue(profile.has_assertj)
        self.assertTrue(profile.has_mockmvc)

    def test_discover_spring_boot_classes_and_wildcard_imports(self) -> None:
        """验证跳过入口类/接口/DTO，并能通过通配符 import 关联 dto 包下的类源码。"""
        project_dir = Path(__file__).resolve().parent.parent / "target-java-app"
        contexts = discover_java_classes(project_dir)
        billing_contexts = [context for context in contexts if context.fqcn.startswith("com.example.billing.")]
        by_name = {c.class_name: c for c in billing_contexts}

        self.assertEqual(
            set(by_name.keys()),
            {
                "OrderPricingService",
                "RetryPolicyEvaluator",
                "UserAccountManager",
                "OrderApplicationService",
                "OrderController",
            },
        )
        # 入口类、仓储接口、DTO 应默认跳过
        self.assertNotIn("BillingApplication", by_name)
        self.assertNotIn("OrderRepository", by_name)
        self.assertNotIn("CreateOrderRequest", by_name)

        svc_ctx = by_name["OrderApplicationService"]
        self.assertEqual(svc_ctx.spring_role, SpringRole.SERVICE)
        self.assertIn("com.example.billing.dto.CreateOrderRequest", svc_ctx.related_sources)
        self.assertIn("com.example.billing.repository.OrderRepository", svc_ctx.related_sources)

        ctrl_ctx = by_name["OrderController"]
        self.assertEqual(ctrl_ctx.spring_role, SpringRole.CONTROLLER)
        self.assertIn("com.example.billing.service.OrderApplicationService", ctrl_ctx.related_sources)
        self.assertIn("com.example.billing.dto.OrderResponse", ctrl_ctx.related_sources)

    def test_generate_mutants_avoids_comments_and_handles_http_status(self) -> None:
        """验证变异体生成器避开注释/注解，并支持 Spring HttpStatus 变异。"""
        sample = """package com.example;
import org.springframework.http.HttpStatus;

public class DemoController {
    // a + b should not be mutated in comment
    @PostMapping
    public HttpStatus create(int x) {
        if (x <= 0) {
            return HttpStatus.CREATED;
        }
        return HttpStatus.CREATED;
    }
}
"""
        mutants = generate_mutants(sample, max_mutants=5)
        self.assertGreaterEqual(len(mutants), 2)
        for m in mutants:
            self.assertNotIn("package", m.description)
            self.assertNotIn("comment", m.description)
            self.assertNotIn("PostMapping", m.description)
        self.assertTrue(any("HttpStatus.OK" in m.description for m in mutants))


if __name__ == "__main__":
    unittest.main()
