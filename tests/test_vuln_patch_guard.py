"""补丁静态护栏的单元测试。"""

import unittest
from pathlib import Path

from agent.vuln.patch_guard import check_patch

BASELINE_DIR = Path(__file__).resolve().parents[1] / "agent" / "vuln" / "fixtures" / "baseline"
MOCK_DIR = Path(__file__).resolve().parents[1] / "agent" / "vuln" / "fixtures" / "mock"


class PatchGuardTests(unittest.TestCase):
    def _read(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def test_accepts_valid_fixed_patch(self) -> None:
        original = self._read(BASELINE_DIR / "src" / "main" / "java" / "com" / "example" / "security" / "SqlInjectionService.java")
        patched = self._read(MOCK_DIR / "SQLI-01" / "attempt-2.java")
        self.assertEqual(check_patch(original, patched), [])

    def test_rejects_method_deletion(self) -> None:
        original = self._read(BASELINE_DIR / "src" / "main" / "java" / "com" / "example" / "security" / "SqlInjectionService.java")
        patched = original.replace("public List<String> findUsers", "private List<String> findUsers")
        issues = check_patch(original, patched)
        self.assertTrue(any("methods removed" in issue.lower() for issue in issues))

    def test_rejects_empty_and_unchanged_patch(self) -> None:
        original = "public class Demo { public String run() { return \"x\"; } }"
        self.assertTrue(check_patch(original, "   "))
        self.assertTrue(any("identical" in issue for issue in check_patch(original, original)))


if __name__ == "__main__":
    unittest.main()
