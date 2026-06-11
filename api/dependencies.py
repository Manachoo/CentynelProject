"""FastAPI dependencies — auth, database, Supabase client.

In local Docker dev: validates a simple Bearer token against the users table.
In production with Supabase: validates JWTs via Supabase Auth (GoTrue).

Mode is detected automatically: if SUPABASE_URL is set, use Supabase Auth.
Otherwise, fall back to local user table lookup.
"""

import logging
import os
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from api.config import settings
from api.services.supabase import get_supabase

logger = logging.getLogger(__name__)

security = HTTPBearer(auto_error=False)

# Test user ID for local dev
LOCAL_TEST_USER_ID = UUID("00000000-0000-0000-0000-000000000001")


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict:
    """Extract and validate the current user.

    - Supabase mode (SUPABASE_URL set): validates JWT via Supabase Auth.
    - Local mode: validates token against the users table, or returns test user.
    """
    # ── Supabase mode ─────────────────────────────────────────────
    if settings.supabase_url:
        return await _auth_supabase(credentials)

    # ── Local mode ────────────────────────────────────────────────
    return await _auth_local(credentials)


async def _auth_supabase(
    credentials: HTTPAuthorizationCredentials | None,
) -> dict:
    """Validate JWT via Supabase Auth."""
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    token = credentials.credentials
    supabase = get_supabase()

    try:
        user_response = supabase.auth.get_user(token)
        return user_response.user.model_dump()
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


async def _auth_local(
    credentials: HTTPAuthorizationCredentials | None,
) -> dict:
    """Local dev auth — token lookup or test user fallback."""
    # No auth header → return test user (MVP convenience)
    if not credentials:
        return {
            "id": str(LOCAL_TEST_USER_ID),
            "email": "test@ia-forense.dev",
            "tier": "free",
        }

    token = credentials.credentials

    # Token format: "user:{user_id}" (MVP simple token)
    if token.startswith("user:"):
        user_id = token.removeprefix("user:")
        return {"id": user_id, "email": f"{user_id}@local.dev", "tier": "free"}

    # Legacy: check against users table
    import psycopg2

    try:
        conn = psycopg2.connect(settings.database_url)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, email, tier FROM users WHERE id = %s",
                (token,),
            )
            row = cur.fetchone()
        conn.close()

        if row:
            return {"id": str(row[0]), "email": row[1], "tier": row[2]}
    except Exception:
        pass

    raise HTTPException(status_code=401, detail="Invalid token")
