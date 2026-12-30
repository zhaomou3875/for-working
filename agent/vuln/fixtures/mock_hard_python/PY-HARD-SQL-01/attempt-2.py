"""Order repository with status filtering and caller-selected sorting."""

from __future__ import annotations

import sqlite3
from typing import Any

ALLOWED_SORT_COLUMNS = {"id": "id", "amount": "amount"}


def find_orders(
    conn: sqlite3.Connection,
    status: str,
    sort_column: str = "id",
) -> list[tuple[Any, ...]]:
    order_column = ALLOWED_SORT_COLUMNS.get(sort_column)
    if order_column is None:
        raise ValueError("unsupported sort column")
    base_query = "SELECT id, customer, amount, status FROM orders WHERE status = ?"
    query = base_query + " ORDER BY " + order_column
    return conn.execute(query, (status,)).fetchall()
