"""Scan orchestration — creates scan records and dispatches Celery tasks.

Works in two modes:
- Local Docker: direct psycopg2 connection (SUPABASE_URL not set)
- Supabase cloud: supabase-py client (SUPABASE_URL set)
"""

import logging
from uuid import UUID, uuid4

import psycopg2
import psycopg2.extras

from api.config import settings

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
) -> UUID:
    """Insert a PENDING scan record and queue the audit task.

    The github_token and api_key are passed directly to the Celery task — NEVER stored in DB.
    """
    scan_id = uuid4()

    conn = psycopg2.connect(settings.database_url)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO scans (id, user_id, repo_url, status)
                   VALUES (%s, %s, %s, 'pending')
                   RETURNING id""",
                (scan_id, user_id, repo_url),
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
    )

    logger.info("Scan %s queued for %s", scan_id, repo_url)
    return scan_id
