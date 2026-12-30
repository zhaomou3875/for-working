from app.file_service import read_document


def test_reads_file_inside_base_dir(tmp_path) -> None:
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    assert read_document(str(tmp_path), "notes.txt") == "hello"
