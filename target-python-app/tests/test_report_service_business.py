from app.report_service import load_report


def test_reads_report_inside_directory(tmp_path) -> None:
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "q1.txt").write_text("Q1 revenue", encoding="utf-8")
    assert load_report(str(report_dir), "q1.txt") == "Q1 revenue"
