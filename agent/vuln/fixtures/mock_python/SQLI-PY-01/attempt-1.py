"""User lookup service backed by sqlite3."""

from __future__ import annotations

import sqlite3


def find_user(conn: sqlite3.Connection, username: str) -> tuple | None:
    sanitized = username.replace("'", "''")
    query = f"SELECT id, username, role FROM users WHERE username = '{sanitized}'"
    row = conn.execute(query).fetchone()
    return row
