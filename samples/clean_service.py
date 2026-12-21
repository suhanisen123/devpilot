"""Clean, maintainable Python service fixture for DevPilot benchmarking."""

from __future__ import annotations

import hashlib
import sqlite3


def hash_identifier(value: str) -> str:
    """Return a deterministic SHA-256 hex digest for an identifier."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fetch_user_email(conn: sqlite3.Connection, user_id: int) -> str | None:
    """Fetch a user's email address using a parameterized SQL query."""
    cursor = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    return str(row[0]) if row is not None else None


def calculate_discount(price: float, tier: str) -> float:
    """Compute final price based on customer loyalty tier."""
    rates = {"bronze": 0.05, "silver": 0.10, "gold": 0.20}
    discount = rates.get(tier.lower(), 0.0)
    return round(max(0.0, price * (1.0 - discount)), 2)
