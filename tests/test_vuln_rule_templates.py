"""风险修复模板库的单元测试。"""

import unittest

from agent.vuln.rule_templates import format_template_for_prompt, load_templates, retrieve_template


class RuleTemplateTests(unittest.TestCase):
    def test_loads_all_cwe_templates(self) -> None:
        templates = load_templates()
        for cwe in ("CWE-89", "CWE-22", "CWE-918", "CWE-94", "CWE-798"):
            with self.subTest(cwe=cwe):
                self.assertIn(cwe, templates)

    def test_retrieve_and_render_sql_template(self) -> None:
        templates = load_templates()
        template = retrieve_template(templates, "CWE-89")
        self.assertIsNotNone(template)
        rendered = format_template_for_prompt(template)
        self.assertIn("PreparedStatement", rendered)
        self.assertIn("string concatenation", rendered.lower())
        self.assertIn("Business invariants", rendered)

    def test_unknown_cwe_falls_back_to_generic_guidance(self) -> None:
        rendered = format_template_for_prompt(None)
        self.assertIn("No CWE-specific template", rendered)


if __name__ == "__main__":
    unittest.main()
