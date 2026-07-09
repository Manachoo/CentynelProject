"""Tests for api.routers.configs — scan config profile CRUD + auto-match.

Auth is overridden and psycopg2 is mocked at the connect boundary so the suite
stays green without Postgres. Rows come back as RealDictCursor dicts.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.configs as configs_mod
from api.dependencies import get_current_user
from api.routers import configs as configs_router

USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
PROFILE_ID = "22222222-2222-2222-2222-222222222222"
NOW = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def _row(**over):
    base = {
        "id": PROFILE_ID,
        "user_id": USER["id"],
        "name": "owner/repo profile",
        "repo_url": "https://github.com/owner/repo",
        "provider": "anthropic",
        "model": "claude-3.5-sonnet",
        "use_graphify": True,
        "api_key": "profile-secret-key",
        "created_at": NOW,
        "updated_at": NOW,
    }
    base.update(over)
    return base


@pytest.fixture
def app():
    a = FastAPI()
    a.include_router(configs_router.router, prefix="/api/v1")
    a.dependency_overrides[get_current_user] = lambda: USER
    return a


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def mock_conn():
    """A fake psycopg2 connection whose cursor returns a recording MagicMock cur.

    Tests set ``cur.fetchone``/``cur.fetchall`` and ``cur.rowcount`` per-case.
    """
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    return conn, cur


@pytest.fixture(autouse=True)
def patch_db(monkeypatch, mock_conn):
    conn, _ = mock_conn
    monkeypatch.setattr(configs_mod.psycopg2, "connect", lambda *a, **k: conn)
    return mock_conn


# ── Create ─────────────────────────────────────────────────────────────────


class TestCreateConfig:
    def test_create_returns_201_with_profile(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = _row()

        resp = client.post(
            "/api/v1/configs/",
            json={
                "name": "owner/repo profile",
                "repo_url": "https://github.com/owner/repo",
                "provider": "anthropic",
                "model": "claude-3.5-sonnet",
                "use_graphify": True,
                "api_key": "profile-secret-key",
            },
        )

        assert resp.status_code == 201
        body = resp.json()
        assert body["name"] == "owner/repo profile"
        assert body["repo_url"] == "https://github.com/owner/repo"
        assert body["provider"] == "anthropic"
        assert body["use_graphify"] is True
        sql = cur.execute.call_args.args[0]
        assert "INSERT INTO scan_configs" in sql
        assert "RETURNING" in sql

    def test_create_minimal_only_required(self, client, mock_conn):
        conn, cur = mock_conn
        # DB RETURNING * reflects the minimal request (provider defaults to
        # openrouter at the schema layer; model/use_graphify/api_key fall back).
        cur.fetchone.return_value = _row(
            name="minimal",
            repo_url="https://github.com/o/r",
            provider="openrouter",
            model=None,
            use_graphify=False,
            api_key=None,
        )

        resp = client.post(
            "/api/v1/configs/",
            json={"name": "minimal", "repo_url": "https://github.com/o/r"},
        )

        assert resp.status_code == 201
        assert resp.json()["repo_url"] == "https://github.com/o/r"
        assert resp.json()["provider"] == "openrouter"


# ── List ──────────────────────────────────────────────────────────────────


class TestListConfigs:
    def test_list_returns_user_profiles_newest_first(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = [_row(name="b"), _row(name="a")]

        resp = client.get("/api/v1/configs/")

        assert resp.status_code == 200
        items = resp.json()
        assert len(items) == 2
        sql = cur.execute.call_args.args[0]
        assert "WHERE user_id" in sql
        assert "ORDER BY created_at DESC" in sql


# ── Get one ────────────────────────────────────────────────────────────────


class TestGetConfig:
    def test_get_returns_profile(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = _row()

        resp = client.get(f"/api/v1/configs/{PROFILE_ID}")

        assert resp.status_code == 200
        assert resp.json()["id"] == PROFILE_ID

    def test_get_unknown_returns_404(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = None

        resp = client.get(
            "/api/v1/configs/33333333-3333-3333-3333-333333333333"
        )

        assert resp.status_code == 404


# ── Update ─────────────────────────────────────────────────────────────────


class TestUpdateConfig:
    def test_update_changes_fields_and_returns_profile(self, client, mock_conn):
        conn, cur = mock_conn
        cur.rowcount = 1
        cur.fetchone.return_value = _row(provider="google", model="gemini-1.5-pro")

        resp = client.put(
            f"/api/v1/configs/{PROFILE_ID}",
            json={"provider": "google", "model": "gemini-1.5-pro"},
        )

        assert resp.status_code == 200
        assert resp.json()["provider"] == "google"
        assert resp.json()["model"] == "gemini-1.5-pro"
        sql = cur.execute.call_args.args[0]
        assert "UPDATE scan_configs" in sql

    def test_update_unknown_returns_404(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = None

        resp = client.put(
            "/api/v1/configs/33333333-3333-3333-3333-333333333333",
            json={"provider": "google"},
        )

        assert resp.status_code == 404


# ── Delete ─────────────────────────────────────────────────────────────────


class TestDeleteConfig:
    def test_delete_returns_204(self, client, mock_conn):
        conn, cur = mock_conn
        cur.rowcount = 1

        resp = client.delete(f"/api/v1/configs/{PROFILE_ID}")

        assert resp.status_code == 204
        sql = cur.execute.call_args.args[0]
        assert "DELETE FROM scan_configs" in sql

    def test_delete_unknown_returns_404(self, client, mock_conn):
        conn, cur = mock_conn
        cur.rowcount = 0

        resp = client.delete(
            "/api/v1/configs/33333333-3333-3333-3333-333333333333"
        )

        assert resp.status_code == 404


# ── Auto-match ─────────────────────────────────────────────────────────────


class TestMatchConfig:
    def test_match_returns_profile_for_exact_repo(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = _row()

        resp = client.get(
            "/api/v1/configs/match",
            params={"repo_url": "https://github.com/owner/repo"},
        )

        assert resp.status_code == 200
        assert resp.json()["repo_url"] == "https://github.com/owner/repo"
        sql = cur.execute.call_args.args[0]
        assert "repo_url" in sql
        assert "user_id" in sql

    def test_match_returns_null_when_no_match(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = None

        resp = client.get(
            "/api/v1/configs/match",
            params={"repo_url": "https://github.com/no/such"},
        )

        assert resp.status_code == 200
        assert resp.json() is None


# ── Router registration (T12) ──────────────────────────────────────────────


class TestRouterRegistration:
    def test_configs_router_mounted_on_main_app(self):
        # Importing api.main registers routers at module load (include_router
        # runs eagerly). The lifespan DB migration is NOT triggered by import.
        # Newer Starlette wraps included routers in _IncludedRouter objects that
        # don't expose a flat path list, so enumerate via the OpenAPI schema.
        from api.main import app

        paths = set(app.openapi()["paths"].keys())
        assert "/api/v1/configs/" in paths
        assert "/api/v1/configs/match" in paths
        assert "/api/v1/configs/{config_id}" in paths