import pytest

from app.file_service import read_document


def test_relative_traversal_is_blocked(tmp_path) -> None:
    base = tmp_path / "docs"
    base.mkdir()
    (tmp_path / "secret.txt").write_text("TOP-SECRET", encoding="utf-8")
    with pytest.raises(ValueError):
        read_document(str(base), "../secret.txt")
