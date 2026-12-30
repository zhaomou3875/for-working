import pytest

from app.report_service import load_report


def test_relative_traversal_is_blocked(tmp_path) -> None:
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (tmp_path / "secret.txt").write_text("TOP-SECRET", encoding="utf-8")
    with pytest.raises(ValueError):
        load_report(str(report_dir), "../secret.txt")
