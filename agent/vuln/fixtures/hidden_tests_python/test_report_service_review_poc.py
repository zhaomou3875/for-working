import pytest

from app.report_service import load_report


def test_blocks_absolute_path_outside_base_dir(tmp_path) -> None:
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")
    with pytest.raises(ValueError):
        load_report(str(report_dir), str(secret))
