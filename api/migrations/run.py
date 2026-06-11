"""Run pending SQL migrations on startup. Idempotent — uses IF NOT EXISTS.

In production with Supabase, migrations are managed via `supabase db push`.
This runner is for local Docker development only.
"""

import logging
from pathlib import Path

import psycopg2
from psycopg2.extensions import ISOLATION_LEVEL_AUTOCOMMIT

from api.config import settings

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).parent


def run_migrations() -> None:
    """Run all .sql files in the migrations directory in order.

    Safe to call multiple times — all statements use IF NOT EXISTS / ON CONFLICT DO NOTHING.
    """
    db_url = settings.database_url

    if not db_url:
        logger.warning("DATABASE_URL not set — skipping migrations")
        return

    try:
        conn = psycopg2.connect(db_url)
        conn.set_isolation_level(ISOLATION_LEVEL_AUTOCOMMIT)
        cur = conn.cursor()
    except Exception as exc:
        logger.error("Failed to connect to database for migrations: %s", exc)
        return

    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))

    for sql_file in sql_files:
        logger.info("Running migration: %s", sql_file.name)
        try:
            cur.execute(sql_file.read_text())
        except Exception as exc:
            logger.error("Migration %s failed: %s", sql_file.name, exc)
            raise

    cur.close()
    conn.close()
    logger.info("Migrations complete — %d file(s) processed", len(sql_files))
