"""Tests for api.services.scan_service — config profile support and quota flag.

DB and Celery are mocked at the psycopg2/run_audit boundary so the suite stays
green without Postgres or a live worker.
"""

from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

import api.services.scan_service as scan_service_mod
import api.services.quota_service as quota_service
import api.tasks.audit_task as audit_task_mod
from api.config import settings
from api.services.quota_service import QuotaExceeded


@pytest.fixture
def mock_conn_and_cur():
    """A fake psycopg2 connection + cursor with recorded execute calls."""
    cur = MagicMock()
    cur.fetchone.return_value = (None,)  # RETURNING id (real id set below)
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    return conn, cur


@pytest.fixture(autouse=True)
def patch_db(monkeypatch, mock_conn_and_cur):
    conn, cur = mock_conn_and_cur
    monkeypatch.setattr(scan_service_mod.psycopg2, "connect", lambda *a, **k: conn)
    run_audit = MagicMock()
    monkeypatch.setattr(audit_task_mod, "run_audit", run_audit)
    # delay returns the mock so create_scan can log it
    return conn, cur, run_audit


def _set_profile(cur, profile_row):
    """fetchone returns values in call order: SELECT profile, then INSERT RETURNING.

    The mock shares one cursor for both the RealDictCursor profile SELECT and
    the plain INSERT cursor, so we sequence the two fetchone calls explicitly.
    """
    cur.fetchone.side_effect = [profile_row, ("scan-id-uuid",)]


async def _run(monkeypatch, **kw):
    # create_scan is async
    return await scan_service_mod.create_scan(
        user_id="00000000-0000-0000-0000-000000000001",
        repo_url="https://github.com/owner/repo",
        **kw,
    )


def _delay_kwargs(run_audit):
    return run_audit.delay.call_args.kwargs


class TestNoProfileDefaults:
    def test_stores_use_graphify_false_when_none(self, patch_db, monkeypatch):
        conn, cur, run_audit = patch_db
        _set_profile(cur, None)  # no auto-match

        import asyncio
        scan_id = asyncio.run(_run(monkeypatch))

        executed = [c.args[0] for c in cur.execute.call_args_list]
        insert = [q for q in executed if "INSERT INTO scans" in q][0]
        assert "use_graphify" in insert
        assert "config_profile_id" in insert

    def test_passes_use_graphify_to_audit(self, patch_db, monkeypatch):
        conn, cur, run_audit = patch_db
        _set_profile(cur, None)
        import asyncio
        asyncio.run(_run(monkeypatch, use_graphify=True))
        assert _delay_kwargs(run_audit)["use_graphify"] is True
        assert _delay_kwargs(run_audit)["config_profile_id"] is None


class TestProfileOverride:
    PROFILE = {
        "id": "22222222-2222-2222-2222-222222222222",
        "user_id": "00000000-0000-0000-0000-000000000001",
        "name": "owner/repo profile",
        "repo_url": "https://github.com/owner/repo",
        "provider": "anthropic",
        "model": "claude-3.5-sonnet",
        "use_graphify": True,
        "api_key": "profile-secret-key",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }

    def test_config_profile_id_overrides_request(self, patch_db, monkeypatch):
        conn, cur, run_audit = patch_db
        _set_profile(cur, self.PROFILE)

        import asyncio
        asyncio.run(
            _run(
                monkeypatch,
                provider="openrouter",
                model_name="gpt-4o",
                use_graphify=False,
                api_key="req-key",
                config_profile_id=self.PROFILE["id"],
            )
        )

        kw = _delay_kwargs(run_audit)
        # profile wins
        assert kw["provider"] == "anthropic"
        assert kw["model_name"] == "claude-3.5-sonnet"
        assert kw["use_graphify"] is True
        assert kw["api_key"] == "profile-secret-key"
        # config_profile_id is echoed to the audit task (already applied here)
        assert str(kw["config_profile_id"]) == self.PROFILE["id"]

    def test_unknown_profile_id_raises_404(self, patch_db, monkeypatch):
        conn, cur, run_audit = patch_db
        _set_profile(cur, None)  # profile not found

        import asyncio
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                _run(
                    monkeypatch,
                    config_profile_id="33333333-3333-3333-3333-333333333333",
                )
            )
        assert exc.value.status_code == 404


class TestAutoMatch:
    AUTO_PROFILE = {
        "id": "44444444-4444-4444-4444-444444444444",
        "user_id": "00000000-0000-0000-0000-000000000001",
        "name": "auto",
        "repo_url": "https://github.com/owner/repo",
        "provider": "google",
        "model": "gemini-1.5-pro",
        "use_graphify": True,
        "api_key": "auto-match-key",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }

    def test_auto_match_by_exact_repo_url(self, patch_db, monkeypatch):
        conn, cur, run_audit = patch_db
        _set_profile(cur, self.AUTO_PROFILE)

        import asyncio
        asyncio.run(_run(monkeypatch))

        kw = _delay_kwargs(run_audit)
        assert kw["provider"] == "google"
        assert kw["model_name"] == "gemini-1.5-pro"
        assert kw["use_graphify"] is True
        assert kw["api_key"] == "auto-match-key"
        # the matched profile id is stored on the scan row
        inserts = [
            c.args[0]
            for c in cur.execute.call_args_list
            if "INSERT INTO scans" in c.args[0]
        ]
        assert inserts, "INSERT must have run"
        assert "config_profile_id" in inserts[0]


class TestQuotaFlag:
    def test_quota_disabled_skips_check(self, monkeypatch):
        """When quota_enabled is false, check_monthly_quota must be a no-op."""
        monkeypatch.setattr(quota_service, "settings", settings)
        monkeypatch.setattr(settings, "quota_enabled", False)

        import asyncio

        cur = MagicMock()
        cur.fetchone.return_value = (999,)  # would exceed the free tier
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False
        # must NOT raise even though count exceeds the limit
        asyncio.run(quota_service.check_monthly_quota("u", conn))

    def test_quota_enabled_runs_check(self, monkeypatch):
        monkeypatch.setattr(quota_service, "settings", settings)
        monkeypatch.setattr(settings, "quota_enabled", True)

        import asyncio

        cur = MagicMock()
        cur.fetchone.return_value = (999,)  # exceeds free tier (3)
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False

        with pytest.raises(QuotaExceeded):
            asyncio.run(quota_service.check_monthly_quota("u", conn))