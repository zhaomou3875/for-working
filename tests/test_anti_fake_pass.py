"""针对静态防“假通过”检查器（anti_fake_pass.py）的单元测试（含 Spring Boot / Mockito / AssertJ / MockMvc）。"""

import unittest

from agent.anti_fake_pass import check_test_quality
from agent.models import SpringRole


class AntiFakePassTests(unittest.TestCase):
    def test_accepts_valid_junit5_test(self) -> None:
        """正常的 JUnit 5 测试应当通过静态质量检查。"""
        code = """
        package com.example.billing;
        import org.junit.jupiter.api.Test;
        import static org.junit.jupiter.api.Assertions.*;

        public class RetryPolicyEvaluatorTest {
            @Test
            void testShouldRetry() {
                RetryPolicyEvaluator evaluator = new RetryPolicyEvaluator(3, 100, 1000);
                assertTrue(evaluator.shouldRetry(1, 503));
            }
        }
        """
        res = check_test_quality(code, "RetryPolicyEvaluator")
        self.assertTrue(res.passed, msg=f"Unexpected issues: {res.issues}")
        self.assertEqual(res.test_method_count, 1)
        self.assertEqual(res.assertion_count, 1)

    def test_accepts_mockito_assertj_and_mockmvc_assertions(self) -> None:
        """Spring Boot 测试中常见的 Mockito verify、AssertJ assertThat 与 MockMvc .andExpect 应视为有效断言。"""
        service_test = """
        package com.example.billing.service;
        import org.junit.jupiter.api.Test;
        import static org.assertj.core.api.Assertions.assertThat;
        import static org.mockito.Mockito.verify;

        public class OrderApplicationServiceTest {
            @Test
            void testCreate() {
                OrderApplicationService svc = null;
                assertThat("ORD-1").startsWith("ORD-");
                verify(svc);
            }
        }
        """
        res_svc = check_test_quality(service_test, "OrderApplicationService", spring_role=SpringRole.SERVICE)
        self.assertTrue(res_svc.passed, msg=f"Unexpected issues: {res_svc.issues}")

        ctrl_test = """
        package com.example.billing.controller;
        import org.junit.jupiter.api.Test;

        public class OrderControllerTest {
            @Test
            void testEndpoint() throws Exception {
                OrderController ctrl = null;
                mockMvc.perform(null).andExpect(status().isCreated());
            }
        }
        """
        res_ctrl = check_test_quality(ctrl_test, "OrderController", spring_role=SpringRole.CONTROLLER)
        self.assertTrue(res_ctrl.passed, msg=f"Unexpected issues: {res_ctrl.issues}")

    def test_rejects_mockito_stub_only_without_assertions(self) -> None:
        """仅调用 Mockito when(...).thenReturn(...) 打桩但无断言或 verify 的测试必须拦截。"""
        code = """
        package com.example.billing.service;
        import org.junit.jupiter.api.Test;
        import static org.mockito.Mockito.when;

        public class OrderApplicationServiceTest {
            @Test
            void stubOnly() {
                OrderApplicationService svc = null;
                when(svc.toString()).thenReturn("ok");
            }
        }
        """
        res = check_test_quality(code, "OrderApplicationService", spring_role=SpringRole.SERVICE)
        self.assertFalse(res.passed)
        self.assertTrue(any("when/given" in issue for issue in res.issues))

    def test_rejects_spring_boot_test_misuse_on_service_and_controller(self) -> None:
        """对 @Service / @RestController 滥用全容器 @SpringBootTest 时应提示改用切片或 Mockito。"""
        code = """
        package com.example.billing.service;
        import org.junit.jupiter.api.Test;
        import org.springframework.boot.test.context.SpringBootTest;
        import static org.junit.jupiter.api.Assertions.*;

        @SpringBootTest
        public class OrderApplicationServiceTest {
            @Test
            void testIt() {
                OrderApplicationService svc = null;
                assertNotNull("x");
            }
        }
        """
        res = check_test_quality(code, "OrderApplicationService", spring_role=SpringRole.SERVICE)
        self.assertFalse(res.passed)
        self.assertTrue(any("@SpringBootTest" in issue for issue in res.issues))

    def test_rejects_tautology_and_empty_catch(self) -> None:
        """必须拦截 assertTrue(true) 同义反复断言以及空的 catch 吞异常块。"""
        code = """
        package com.example.billing;
        import org.junit.jupiter.api.Test;
        import static org.junit.jupiter.api.Assertions.*;

        public class OrderPricingServiceTest {
            @Test
            void fakeTest() {
                OrderPricingService s = new OrderPricingService();
                try {
                    s.toString();
                } catch (Exception e) {}
                assertTrue(true);
            }
        }
        """
        res = check_test_quality(code, "OrderPricingService")
        self.assertFalse(res.passed)
        joined = "\n".join(res.issues)
        self.assertIn("tautological", joined)
        self.assertIn("empty `catch`", joined)

    def test_rejects_method_without_assertions(self) -> None:
        """只调用业务方法但不做任何断言的测试方法应当被拦截。"""
        code = """
        package com.example.billing;
        import org.junit.jupiter.api.Test;

        public class UserAccountManagerTest {
            @Test
            void noAssert() {
                UserAccountManager mgr = new UserAccountManager("A1", 100L);
                mgr.deposit(50L);
            }
        }
        """
        res = check_test_quality(code, "UserAccountManager")
        self.assertFalse(res.passed)
        self.assertTrue(any("zero assertions" in issue for issue in res.issues))

    def test_rejects_junit4_and_missing_target_reference(self) -> None:
        """混用 JUnit 4 或测试中完全没用到目标类时应当报错。"""
        code = """
        import org.junit.Test;
        import static org.junit.Assert.*;

        public class DummyTest {
            @Test
            public void testSomething() {
                assertEquals(1, 1);
            }
        }
        """
        res = check_test_quality(code, "OrderPricingService")
        self.assertFalse(res.passed)
        joined = "\n".join(res.issues)
        self.assertIn("JUnit 4", joined)
        self.assertIn("OrderPricingService", joined)


if __name__ == "__main__":
    unittest.main()
