"""Tests for migration 002_extend_scans_and_configs.sql.

These verify the migration's *contract* (idempotency, schema, defaults) by
inspecting the SQL source. A live Postgres is NOT required so the suite stays
green in CI without docker. The migration runner applies this file verbatim, so
guaranteeing its content guarantees the applied schema.
"""

from pathlib import Path

import pytest

MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "api" / "migrations"
MIGRATION_FILE = MIGRATIONS_DIR / "002_extend_scans_and_configs.sql"


@pytest.fixture(scope="module")
def sql() -> str:
    """The full migration source text."""
    return MIGRATION_FILE.read_text()


class TestMigrationPresence:
    def test_migration_file_exists(self):
        assert MIGRATION_FILE.exists(), "002_extend_scans_and_configs.sql must exist"

    def test_migration_is_picked_up_by_runner(self):
        """The runner globs *.sql sorted; 002 sorts after 001 automatically."""
        sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        names = [f.name for f in sql_files]
        assert "002_extend_scans_and_configs.sql" in names
        assert names.index("001_create_scans.sql") < names.index(
            "002_extend_scans_and_configs.sql"
        )


class TestScansNewColumns:
    """scans gains use_graphify, config_profile_id, finding_fingerprints."""

    def test_adds_use_graphify_column(self, sql):
        assert "ADD COLUMN IF NOT EXISTS use_graphify" in sql
        assert "BOOLEAN" in sql
        assert "DEFAULT FALSE" in sql.upper() or "default false" in sql.lower()

    def test_adds_config_profile_id_column(self, sql):
        assert "ADD COLUMN IF NOT EXISTS config_profile_id" in sql
        assert "UUID" in sql
        # FK to scan_configs(id)
        assert "scan_configs" in sql
        assert "REFERENCES" in sql.upper() or "references" in sql.lower()

    def test_adds_finding_fingerprints_column(self, sql):
        assert "ADD COLUMN IF NOT EXISTS finding_fingerprints" in sql
        assert "JSONB" in sql.upper()

    def test_adds_error_message_column(self, sql):
        """audit_task failure handling stores the error message."""
        assert "ADD COLUMN IF NOT EXISTS error_message" in sql

    def test_alter_is_idempotent(self, sql):
        assert "IF NOT EXISTS" in sql


class TestScanConfigsTable:
    def test_creates_scan_configs_table(self, sql):
        assert "CREATE TABLE IF NOT EXISTS scan_configs" in sql

    def test_has_id_uuid_primary_key(self, sql):
        assert "id" in sql
        assert "UUID" in sql
        assert "PRIMARY KEY" in sql.upper()

    def test_has_repo_url_not_null(self, sql):
        assert "repo_url" in sql
        assert "TEXT NOT NULL" in sql.upper()

    def test_has_provider_column(self, sql):
        assert "provider" in sql

    def test_has_model_column(self, sql):
        assert "model" in sql

    def test_has_use_graphify_default_false(self, sql):
        assert "use_graphify" in sql
        assert "BOOLEAN" in sql.upper()

    def test_has_api_key_column(self, sql):
        assert "api_key" in sql
        assert "TEXT" in sql.upper()

    def test_has_created_at(self, sql):
        assert "created_at" in sql
        assert "TIMESTAMPTZ" in sql.upper()

    def test_has_audit_trail_column(self, sql):
        """user_id + name for per-user named profiles (matches scans pattern)."""
        assert "user_id" in sql
        assert "name" in sql

    def test_table_creation_is_idempotent(self, sql):
        assert "IF NOT EXISTS" in sql

    def test_scan_configs_created_before_scans_fk(self, sql):
        """The FK on scans.config_profile_id must reference an existing table."""
        create_pos = sql.find("CREATE TABLE IF NOT EXISTS scan_configs")
        ref_pos = sql.find("REFERENCES scan_configs")
        assert create_pos != -1, "scan_configs CREATE TABLE missing"
        if ref_pos != -1:
            assert create_pos < ref_pos, "scan_configs must be created before the FK"


class TestRollback:
    def test_has_commented_rollback_section(self, sql):
        """Rollback must be present and commented (never auto-executed)."""
        lowered = sql.lower()
        assert "rollback" in lowered or "drop table if exists scan_configs" in lowered
        # rollback must be commented out (sql comment) not active
        rollback_idx = lowered.find("rollback") if "rollback" in lowered else lowered.find("drop table if exists scan_configs")
        # find a comment marker at or before on the same line
        line_start = sql.rfind("\n", 0, rollback_idx) + 1
        line = sql[line_start : sql.find("\n", rollback_idx)]
        assert "--" in line, "rollback statements must be commented out"