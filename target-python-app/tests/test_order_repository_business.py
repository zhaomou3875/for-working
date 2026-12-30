import sqlite3

from app.order_repository import find_orders


def _connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, amount INTEGER, status TEXT)"
    )
    conn.executemany(
        "INSERT INTO orders VALUES (?, ?, ?, ?)",
        [
            (1, "alice", 30, "paid"),
            (2, "bob", 10, "pending"),
            (3, "carol", 20, "paid"),
        ],
    )
    return conn


def test_filters_by_status_with_default_sort() -> None:
    rows = find_orders(_connection(), "paid")
    assert [row[0] for row in rows] == [1, 3]


def test_sorts_by_allowlisted_amount_column() -> None:
    rows = find_orders(_connection(), "paid", "amount")
    assert [row[0] for row in rows] == [3, 1]
