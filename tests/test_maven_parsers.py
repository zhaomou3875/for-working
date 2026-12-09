"""针对 Maven 编译报错、Surefire XML 与 JaCoCo XML 解析器的单元测试。"""

import tempfile
import unittest
from pathlib import Path

from agent.maven_sandbox import (
    parse_jacoco_coverage,
    parse_javac_errors,
    parse_surefire_failures,
)


class MavenParsersTests(unittest.TestCase):
    def test_parse_javac_errors_windows_and_posix_paths(self) -> None:
        """验证能正确解析带盘符的 javac 错误行号以及紧随其后的 symbol/location 详情。"""
        output = """
[INFO] Compiling 1 source file
[ERROR] /D:/project for work/target-java-app/src/test/java/com/example/billing/OrderPricingServiceTest.java:[11,24] cannot find symbol
[ERROR]   symbol:   method calculateTotal(java.math.BigDecimal,int,boolean,<nulltype>)
[ERROR]   location: variable service of type com.example.billing.OrderPricingService
[ERROR] -> [Help 1]
"""
        errors = parse_javac_errors(output)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].line, 11)
        self.assertEqual(errors[0].column, 24)
        self.assertIn("cannot find symbol", errors[0].message)
        self.assertIn("calculateTotal", errors[0].message)

    def test_parse_surefire_failures(self) -> None:
        """验证从 Surefire TEST-*.xml 中准确抽取断言失败方法与期望值差异。"""
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.example.billing.UserAccountManagerTest" tests="1" failures="1" errors="0">
  <testcase name="testTransferBetweenAccounts" classname="com.example.billing.UserAccountManagerTest" time="0.02">
    <failure message="expected: &lt;900&gt; but was: &lt;800&gt;" type="org.opentest4j.AssertionFailedError">org.opentest4j.AssertionFailedError: expected: &lt;900&gt; but was: &lt;800&gt;
    at com.example.billing.UserAccountManagerTest.testTransferBetweenAccounts(UserAccountManagerTest.java:13)</failure>
  </testcase>
</testsuite>
"""
        with tempfile.TemporaryDirectory() as tmp:
            surefire_dir = Path(tmp)
            (surefire_dir / "TEST-com.example.billing.UserAccountManagerTest.xml").write_text(
                xml_content, encoding="utf-8"
            )
            failures = parse_surefire_failures(surefire_dir, test_class_filter="UserAccountManagerTest")
            self.assertEqual(len(failures), 1)
            self.assertEqual(failures[0].test_method, "testTransferBetweenAccounts")
            self.assertIn("900", failures[0].message)

    def test_parse_jacoco_coverage_project_and_class_with_inner_classes(self) -> None:
        """验证项目级与类级覆盖率解析（含主类与静态内部类计数器聚合）。"""
        jacoco_xml = """<?xml version="1.0" encoding="UTF-8"?>
<report name="billing-sandbox-app">
  <package name="com/example/billing">
    <class name="com/example/billing/OrderPricingService" sourcefilename="OrderPricingService.java">
      <counter type="LINE" missed="2" covered="18"/>
      <counter type="BRANCH" missed="1" covered="9"/>
    </class>
    <class name="com/example/billing/OrderPricingService$Coupon" sourcefilename="OrderPricingService.java">
      <counter type="LINE" missed="0" covered="10"/>
      <counter type="BRANCH" missed="0" covered="4"/>
    </class>
  </package>
  <counter type="LINE" missed="5" covered="45"/>
  <counter type="BRANCH" missed="2" covered="18"/>
</report>
"""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "jacoco.xml"
            xml_path.write_text(jacoco_xml, encoding="utf-8")

            proj_cov = parse_jacoco_coverage(xml_path)
            self.assertEqual(proj_cov.line_rate, 90.0)
            self.assertEqual(proj_cov.branch_rate, 90.0)

            cls_cov = parse_jacoco_coverage(xml_path, target_fqcn="com.example.billing.OrderPricingService")
            self.assertEqual(cls_cov.line_covered, 28)
            self.assertEqual(cls_cov.line_missed, 2)
            self.assertEqual(cls_cov.branch_covered, 13)
            self.assertEqual(cls_cov.branch_missed, 1)


if __name__ == "__main__":
    unittest.main()
