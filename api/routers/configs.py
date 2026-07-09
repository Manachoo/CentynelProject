"""Scan config profile endpoints — CRUD + repo auto-match.

A config profile bundles the LLM/graphify settings for a repo so users don't
have to resend them on every scan. The scan submission flow auto-matches a
profile by exact ``repo_url`` (see scan_service._match_profile_by_repo) and
the values on the profile OVERRIDE the per-request values.

Local Docker dev talks to Postgres directly via psycopg2. In Supabase cloud the
same SQL runs over the pooled connection string.
"""

import logging
from uuid import UUID

import psycopg2
import psycopg2.extras
from fastapi import APIRouter, Depends, HTTPException

from api.config import settings
from api.dependencies import get_current_user
from api.models.schemas import (
    ConfigProfileCreate,
    ConfigProfileResponse,
    ConfigProfileUpdate,
)

logger = logging.getLogger(__name__)

psycopg2.extras.register_uuid()

router = APIRouter(prefix="/configs", tags=["configs"])


def _get_conn():
    """Get a database connection for the current request."""
    return psycopg2.connect(settings.database_url)


def _dict_cursor(conn):
    return conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)


@router.post("/", response_model=ConfigProfileResponse, status_code=201)
async def create_config(
    body: ConfigProfileCreate,
    user: dict = Depends(get_current_user),
):
    """Create a config profile for the authenticated user."""
    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                """INSERT INTO scan_configs
                       (user_id, name, repo_url, provider, model, use_graphify, api_key)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)
                   RETURNING *""",
                (
                    user["id"],
                    body.name,
                    body.repo_url,
                    body.provider,
                    body.model,
                    body.use_graphify,
                    body.api_key,
                ),
            )
            row = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    return ConfigProfileResponse(**row)


@router.get("/", response_model=list[ConfigProfileResponse])
async def list_configs(user: dict = Depends(get_current_user)):
    """List all config profiles for the authenticated user, newest first."""
    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM scan_configs WHERE user_id = %s ORDER BY created_at DESC",
                (user["id"],),
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    return [ConfigProfileResponse(**r) for r in rows]


@router.get("/match", response_model=ConfigProfileResponse | None)
async def match_config(
    repo_url: str,
    user: dict = Depends(get_current_user),
):
    """Auto-match a saved profile by exact repo_url for the user.

    Returns ``null`` when no profile matches — the scan flow then falls back to
    the per-request values.
    """
    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM scan_configs WHERE user_id = %s AND repo_url = %s LIMIT 1",
                (user["id"], repo_url),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    return ConfigProfileResponse(**row) if row else None


@router.get("/{config_id}", response_model=ConfigProfileResponse)
async def get_config(
    config_id: UUID,
    user: dict = Depends(get_current_user),
):
    """Get a single config profile owned by the authenticated user."""
    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM scan_configs WHERE id = %s AND user_id = %s",
                (config_id, user["id"]),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Config profile not found")

    return ConfigProfileResponse(**row)


@router.put("/{config_id}", response_model=ConfigProfileResponse)
async def update_config(
    config_id: UUID,
    body: ConfigProfileUpdate,
    user: dict = Depends(get_current_user),
):
    """Partially update a config profile. Only the supplied fields change."""
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        # Nothing to change — fetch and return the current profile.
        conn = _get_conn()
        try:
            with _dict_cursor(conn) as cur:
                cur.execute(
                    "SELECT * FROM scan_configs WHERE id = %s AND user_id = %s",
                    (config_id, user["id"]),
                )
                row = cur.fetchone()
        finally:
            conn.close()
        if not row:
            raise HTTPException(status_code=404, detail="Config profile not found")
        return ConfigProfileResponse(**row)

    set_clause = ", ".join(f"{col} = %s" for col in updates)
    params = list(updates.values()) + [config_id, user["id"]]

    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                f"UPDATE scan_configs SET {set_clause}, updated_at = now() "
                f"WHERE id = %s AND user_id = %s RETURNING *",
                params,
            )
            row = cur.fetchone()
        conn.commit()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Config profile not found")

    return ConfigProfileResponse(**row)


@router.delete("/{config_id}", status_code=204)
async def delete_config(
    config_id: UUID,
    user: dict = Depends(get_current_user),
):
    """Delete a config profile owned by the authenticated user."""
    conn = _get_conn()
    try:
        with _dict_cursor(conn) as cur:
            cur.execute(
                "DELETE FROM scan_configs WHERE id = %s AND user_id = %s",
                (config_id, user["id"]),
            )
            deleted = cur.rowcount
        conn.commit()
    finally:
        conn.close()

    if not deleted:
        raise HTTPException(status_code=404, detail="Config profile not found")