"""HTTP controller — receives user input and delegates to service layer."""

from src.service import get_user_by_id, delete_user


def handle_get_user(request):
    """GET /users/:id — fetches a user by ID."""
    user_id = request.params["id"]
    return get_user_by_id(user_id)


def handle_delete_user(request):
    """DELETE /admin/users/:id — deletes a user (no auth check!)."""
    user_id = request.params["id"]
    return delete_user(user_id)
