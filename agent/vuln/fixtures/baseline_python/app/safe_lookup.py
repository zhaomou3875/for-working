"""Parameterized lookup used as a false-positive sample."""

from __future__ import annotations

import sqlite3


def find_user_safely(conn: sqlite3.Connection, username: str) -> tuple | None:
    query = "SELECT id, username, role FROM users WHERE username = ?"
    return conn.execute(query, (username,)).fetchone()
