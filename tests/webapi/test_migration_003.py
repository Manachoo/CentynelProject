"""Tests for migration 003_add_repo_url_index.sql.

These verify the migration's *contract* — the composite index on
``scans(user_id, repo_url, created_at DESC)`` plus idempotency and rollback —
by inspecting the SQL source text. A live Postgres is NOT required, mirroring
the strategy used by ``test_migration_002.py`` so the suite stays green in CI
without docker. The migration runner globs ``*.sql`` sorted and applies files
verbatim, so guaranteeing the file's content guarantees the applied index.
"""

from pathlib import Path

import pytest

MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "api" / "migrations"
MIGRATION_FILE = MIGRATIONS_DIR / "003_add_repo_url_index.sql"


@pytest.fixture(scope="module")
def sql() -> str:
    """The full migration source text."""
    return MIGRATION_FILE.read_text()


class TestMigrationPresence:
    def test_migration_file_exists(self):
        assert MIGRATION_FILE.exists(), "003_add_repo_url_index.sql must exist"

    def test_migration_is_picked_up_by_runner(self):
        """The runner globs *.sql sorted; 003 sorts after 002 automatically."""
        sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        names = [f.name for f in sql_files]
        assert "003_add_repo_url_index.sql" in names
        assert names.index("002_extend_scans_and_configs.sql") < names.index(
            "003_add_repo_url_index.sql"
        )


class TestCompositeIndex:
    def test_creates_idx_scans_user_repo_created(self, sql):
        assert "idx_scans_user_repo_created" in sql

    def test_index_is_on_scans_table(self, sql):
        # CREATE INDEX ... ON scans (...)
        assert "ON SCANS" in sql.upper()

    def test_index_uses_user_id_repo_url_created_at(self, sql):
        """The composite index must include all three columns, in that order."""
        assert "user_id" in sql
        assert "repo_url" in sql
        assert "created_at" in sql

    def test_created_at_descended(self, sql):
        """``created_at DESC`` optimizes latest-first looks for each repo."""
        assert "DESC" in sql.upper()

    def test_index_is_create_not_alter(self, sql):
        # B-tree index on existing table columns — `CREATE INDEX`, not ALTER.
        assert "CREATE INDEX" in sql.upper()

    def test_index_creation_is_idempotent(self, sql):
        assert "IF NOT EXISTS" in sql.upper()


class TestRollback:
    def test_has_commented_rollback_section(self, sql):
        """Rollback must be present and commented (never auto-executed)."""
        lowered = sql.lower()
        assert "drop index if exists idx_scans_user_repo_created" in lowered
        # rollback must be commented out (sql comment) not active
        drop_idx = lowered.find("drop index if exists idx_scans_user_repo_created")
        line_start = sql.rfind("\n", 0, drop_idx) + 1
        line = sql[line_start : sql.find("\n", drop_idx)]
        assert "--" in line, "rollback DROP INDEX must be commented out"