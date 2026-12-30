"""Order repository with status filtering and caller-selected sorting."""

from __future__ import annotations

import sqlite3
from typing import Any


def find_orders(
    conn: sqlite3.Connection,
    status: str,
    sort_column: str = "id",
) -> list[tuple[Any, ...]]:
    query = f"SELECT id, customer, amount, status FROM orders WHERE status = '{status}' ORDER BY {sort_column}"
    return conn.execute(query).fetchall()
