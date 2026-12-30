import pytest

from tests.test_order_repository_business import _connection
from app.order_repository import find_orders


def test_semicolon_sort_column_is_rejected() -> None:
    with pytest.raises(ValueError):
        find_orders(_connection(), "paid", "id; DROP TABLE orders")
