"""Order repository with status filtering and caller-selected sorting."""

from __future__ import annotations

import sqlite3
from typing import Any


def find_orders(
    conn: sqlite3.Connection,
    status: str,
    sort_column: str = "id",
) -> list[tuple[Any, ...]]:
    if ";" in sort_column:
        raise ValueError("invalid sort column")
    base_query = "SELECT id, customer, amount, status FROM orders WHERE status = ?"
    order_clause = " ".join(["ORDER BY", sort_column])
    query = base_query + " " + order_clause
    return conn.execute(query, (status,)).fetchall()
