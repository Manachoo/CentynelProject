"""Tests for the scan submission endpoint — backward compat + new field wiring.

The web-platform extension makes ``api_key`` optional and adds ``use_graphify``
and ``config_profile_id``. These tests guarantee the legacy request contract
(``repo_url`` + ``api_key`` only) still scans 202, and that the new fields are
actually forwarded into ``scan_service.create_scan``.
"""

from unittest.mock import MagicMock, AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.scans as scans_mod
import api.services.scan_service as scan_service_mod
import api.services.quota_service as quota_service_mod
from api.dependencies import get_current_user
from api.routers import scans as scans_router
from uuid import UUID

USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
SCAN_ID = UUID("11111111-1111-1111-1111-111111111111")


@pytest.fixture
def app():
    a = FastAPI()
    a.include_router(scans_router.router, prefix="/api/v1")
    a.dependency_overrides[get_current_user] = lambda: USER
    return a


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def patched_deps(monkeypatch):
    """Neutralize DB, quota, and the create_scan worker call; capture the kwargs."""
    conn = MagicMock()
    monkeypatch.setattr(scans_mod, "_get_conn", lambda: conn)

    monkeypatch.setattr(
        quota_service_mod, "check_monthly_quota", AsyncMock(return_value=None)
    )

    create_scan = AsyncMock(return_value=SCAN_ID)
    monkeypatch.setattr(scan_service_mod, "create_scan", create_scan)
    return create_scan


class TestBackwardCompat:
    def test_old_request_format_still_accepted(self, client, patched_deps):
        """Legacy clients sent only repo_url + api_key. Must still scan 202."""
        resp = client.post(
            "/api/v1/scans/",
            json={
                "repo_url": "https://github.com/owner/repo",
                "api_key": "sk-legacy",
            },
        )

        assert resp.status_code == 202
        body = resp.json()
        assert body["scan_id"] == str(SCAN_ID)
        # create_scan received the legacy fields with new ones defaulted
        kw = patched_deps.call_args.kwargs
        assert kw["repo_url"] == "https://github.com/owner/repo"
        assert kw["api_key"] == "sk-legacy"
        assert kw["use_graphify"] is False
        assert kw["config_profile_id"] is None

    def test_old_format_without_api_key_still_accepted(self, client, patched_deps):
        """api_key is now optional — falls back to IA_API_KEY in the container."""
        resp = client.post(
            "/api/v1/scans/",
            json={"repo_url": "https://github.com/owner/repo"},
        )

        assert resp.status_code == 202
        kw = patched_deps.call_args.kwargs
        assert kw["api_key"] is None


class TestNewFieldForwarding:
    def test_use_graphify_and_config_profile_forwarded(self, client, patched_deps):
        profile_id = "22222222-2222-2222-2222-222222222222"
        resp = client.post(
            "/api/v1/scans/",
            json={
                "repo_url": "https://github.com/owner/repo",
                "provider": "anthropic",
                "model": "claude-3.5-sonnet",
                "use_graphify": True,
                "config_profile_id": profile_id,
            },
        )

        assert resp.status_code == 202
        kw = patched_deps.call_args.kwargs
        assert kw["use_graphify"] is True
        assert str(kw["config_profile_id"]) == profile_id
        assert kw["provider"] == "anthropic"