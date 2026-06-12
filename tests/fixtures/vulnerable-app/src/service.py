"""Service layer — business logic that calls the DB."""

from src.database import execute_query


def get_user_by_id(user_id):
    """Fetch a user by ID — vulnerable to SQL injection."""
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)


def delete_user(user_id):
    """Delete a user by ID — also vulnerable to SQL injection."""
    query = f"DELETE FROM users WHERE id = {user_id}"
    return execute_query(query)
