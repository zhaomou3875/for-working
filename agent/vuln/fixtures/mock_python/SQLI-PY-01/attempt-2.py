"""User lookup service backed by sqlite3."""

from __future__ import annotations

import sqlite3


def find_user(conn: sqlite3.Connection, username: str) -> tuple | None:
    query = "SELECT id, username, role FROM users WHERE username = ?"
    row = conn.execute(query, (username,)).fetchone()
    return row
