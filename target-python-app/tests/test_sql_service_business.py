import sqlite3

from app.sql_service import find_user


def _connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(1, "alice", "admin"), (2, "bob", "user")],
    )
    return conn


def test_finds_existing_user_by_exact_name() -> None:
    assert find_user(_connection(), "alice") == (1, "alice", "admin")


def test_returns_none_for_unknown_user() -> None:
    assert find_user(_connection(), "nobody") is None
