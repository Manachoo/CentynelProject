"""Database layer — executes raw SQL queries."""

import sqlite3

DB_PATH = ":memory:"


def execute_query(query):
    """Execute a raw SQL query and return results."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.execute(query)
    results = cursor.fetchall()
    conn.close()
    return results
