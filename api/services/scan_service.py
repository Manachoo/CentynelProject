"""Scan orchestration — creates scan records and dispatches Celery tasks.

Works in two modes:
- Local Docker: direct psycopg2 connection (SUPABASE_URL not set)
- Supabase cloud: supabase-py client (SUPABASE_URL set)

Config profile resolution order (per the web-platform spec):
1. If the request supplies ``config_profile_id``, load that profile. Profile
   values OVERRIDE the request values (provider, model, api_key, use_graphify).
2. Otherwise, auto-match a saved profile by exact ``repo_url`` for the user.
3. Otherwise, use the request values as-is (api_key None falls back to env).
"""

import logging
from uuid import UUID, uuid4

import psycopg2
import psycopg2.extras
from fastapi import HTTPException

from api.config import settings
from api.services.url_validator import validate_github_url

logger = logging.getLogger(__name__)

# Register UUID adapter so psycopg2 can handle Python UUID objects
psycopg2.extras.register_uuid()


async def create_scan(
    user_id: str,
    repo_url: str,
    github_token: str | None = None,
    api_key: str | None = None,
    provider: str = "openrouter",
    model_name: str | None = None,
    use_graphify: bool = False,
    config_profile_id: UUID | str | None = None,
) -> UUID:
    """Insert a PENDING scan record and queue the audit task.

    The github_token and api_key are passed directly to the Celery task — NEVER
    stored in DB. When a config profile is resolved, its values override the
    request values (provider, model, api_key, use_graphify).
    """
    # Validate URL BEFORE touching DB or queueing a task.
    validate_github_url(repo_url)

    scan_id = uuid4()

    conn = psycopg2.connect(settings.database_url)
    try:
        # ── Resolve effective config (profile > auto-match > request) ─────────
        profile = None
        if config_profile_id:
            profile = _load_profile_by_id(conn, user_id, config_profile_id)
            if not profile:
                raise HTTPException(
                    status_code=404, detail=f"Config profile {config_profile_id} not found"
                )
        else:
            profile = _match_profile_by_repo(conn, user_id, repo_url)

        if profile:
            # Profile values OVERRIDE request values.
            use_graphify = bool(profile.get("use_graphify", use_graphify))
            provider = profile.get("provider") or provider
            model_name = profile.get("model") or model_name
            api_key = profile.get("api_key") or api_key
            if not config_profile_id:
                # Record which profile auto-matched so the scan is traceable.
                config_profile_id = profile.get("id")

        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO scans (id, user_id, repo_url, status, use_graphify, config_profile_id)
                   VALUES (%s, %s, %s, 'pending', %s, %s)
                   RETURNING id""",
                (scan_id, user_id, repo_url, use_graphify, config_profile_id),
            )
            result = cur.fetchone()
            scan_id = result[0] if result else scan_id
        conn.commit()
    finally:
        conn.close()

    # Queue the Celery task (container handles clone → analyze → cleanup)
    from api.tasks.audit_task import run_audit

    run_audit.delay(
        scan_id=str(scan_id),
        repo_url=repo_url,
        github_token=github_token,
        api_key=api_key,
        provider=provider,
        model_name=model_name,
        use_graphify=use_graphify,
        config_profile_id=config_profile_id,
    )

    logger.info("Scan %s queued for %s", scan_id, repo_url)
    return scan_id


def _load_profile_by_id(conn, user_id: str, config_profile_id) -> dict | None:
    """Load a scan_configs row for the user by id. Returns None if not found."""
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(
            "SELECT * FROM scan_configs WHERE id = %s AND user_id = %s",
            (config_profile_id, user_id),
        )
        return cur.fetchone()


def _match_profile_by_repo(conn, user_id: str, repo_url: str) -> dict | None:
    """Auto-match a saved profile by exact repo_url for the user."""
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(
            "SELECT * FROM scan_configs WHERE user_id = %s AND repo_url = %s LIMIT 1",
            (user_id, repo_url),
        )
        return cur.fetchone()