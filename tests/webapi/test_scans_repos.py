"""Integration tests for the repo-centric scan history endpoints (Phase 1).

Covers:
- ``GET /scans/repos`` — aggregated repo summaries (task 1.3 + test task 4.3)
- ``GET /scans/?repo_url=`` — repo_url filter on the existing list (task 1.4)

Auth is overridden and psycopg2 is mocked via ``_get_conn`` so tests run without
a live Postgres, mirroring ``test_scans_download.py``.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.scans as scans_mod
from api.dependencies import get_current_user
from api.routers import scans as scans_router

USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
REPO_A = "https://github.com/owner/repoA"
REPO_B = "https://github.com/owner/repoB."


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
def mock_conn():
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    return conn, cur


@pytest.fixture(autouse=True)
def patch_db(monkeypatch, mock_conn):
    conn, _ = mock_conn
    monkeypatch.setattr(scans_mod, "_get_conn", lambda: conn)
    return mock_conn


# ── shared factory ────────────────────────────────────────────────────────────

def _dt(month: int) -> datetime:
    return datetime(2026, month, 1, tzinfo=timezone.utc)


def _repos_summary_rows():
    """Three repos, with newest last scan on repoB."""
    return [
        {
            "repo_url": REPO_B,
            "id": "00000000-0000-0000-0000-000000000010",
            "status": "completed",
            "created_at": _dt(7),
            "scan_count": 2,
            "total_findings": 15,
            "critical_count": 3,
            "warning_count": 7,
            "suggestion_count": 5,
            "models_used": ["claude-3.5-sonnet", "gpt-4o"],
        },
        {
            "repo_url": REPO_A,
            "id": "00000000-0000-0000-0000-000000000001",
            "status": "failed",
            "created_at": _dt(5),
            "scan_count": 1,
            "total_findings": 0,
            "critical_count": 0,
            "warning_count": 0,
            "suggestion_count": 0,
            "models_used": [],
        },
    ]


# ── GET /scans/repos ──────────────────────────────────────────────────────────

class TestReposEndpoint:
    def test_route_is_matched_as_literal_not_uuid(self, client, mock_conn):
        """``/repos`` must NOT be parsed as a ``{scan_id}`` UUID param."""
        conn, cur = mock_conn
        cur.fetchall.return_value = _repos_summary_rows()

        resp = client.get("/api/v1/scans/repos")

        # If the route were caught by /{scan_id} we'd get 422, not 200.
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_returns_one_row_per_repo_with_aggregated_fields(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = _repos_summary_rows()

        body = client.get("/api/v1/scans/repos").json()

        assert len(body) == 2
        row = body[0]
        assert set(row.keys()) == {
            "repo_url",
            "latest_scan_id",
            "latest_status",
            "latest_created_at",
            "scan_count",
            "total_findings",
            "severity_counts",
            "models_used",
        }

    def test_excludes_findings_jsonb(self, client, mock_conn):
        conn, cur = mock_conn
        # Even if the SQL selected findings, the response contract excludes them.
        rows = _repos_summary_rows()
        rows[0]["findings"] = {"findings": [{"issue_title": "should not leak"}]}
        cur.fetchall.return_value = rows

        body = client.get("/api/v1/scans/repos").json()

        assert "findings" not in body[0]

    def test_ordered_by_latest_created_at_desc(self, client, mock_conn):
        conn, cur = mock_conn
        # Seed in NON-sorted order; the endpoint relies on SQL ORDER BY.
        rows = list(reversed(_repos_summary_rows()))
        cur.fetchall.return_value = rows

        body = client.get("/api/v1/scans/repos").json()

        # The response preserves the row order returned by the DB.
        assert body[0]["repo_url"] == rows[0]["repo_url"]
        assert body[1]["repo_url"] == rows[1]["repo_url"]

    def test_severity_counts_mapped_from_aggregation(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = _repos_summary_rows()

        body = client.get("/api/v1/scans/repos").json()
        sc = body[0]["severity_counts"]
        assert sc["critical"] == 3
        assert sc["warning"] == 7
        assert sc["suggestion"] == 5

    def test_models_used_empty_for_profile_less_repo(self, client, mock_conn):
        """Decision 3: profile-less scans report an empty models_used list."""
        conn, cur = mock_conn
        cur.fetchall.return_value = _repos_summary_rows()

        body = client.get("/api/v1/scans/repos").json()
        assert body[1]["models_used"] == []
        assert body[0]["models_used"] == ["claude-3.5-sonnet", "gpt-4o"]

    def test_empty_array_for_user_with_no_scans(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = []

        body = client.get("/api/v1/scans/repos").json()

        assert body == []

    def test_query_filters_by_user_id(self, client, mock_conn):
        """The CTE MUST scope by the authenticated user's id."""
        conn, cur = mock_conn
        cur.fetchall.return_value = []

        client.get("/api/v1/scans/repos")

        sql_arg, params = cur.execute.call_args.args
        assert USER["id"] in params
        # Three CTEs bind the user_id three times; assert it appears for each.
        assert params.count(USER["id"]) == 3


# ── GET /scans/?repo_url= ─────────────────────────────────────────────────────

class TestListScansRepoUrlFilter:
    def test_repo_url_filter_includes_repo_url_in_sql_and_params(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = []

        client.get("/api/v1/scans/", params={"repo_url": REPO_A})

        sql_arg, params = cur.execute.call_args.args
        assert "repo_url" in sql_arg.lower()
        assert REPO_A in params

    def test_repo_url_filter_returns_matching_scans(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = [
            {
                "id": "00000000-0000-0000-0000-000000000003",
                "repo_url": REPO_A,
                "commit_hash": None,
                "status": "completed",
                "summary": {"total": 2},
                "use_graphify": False,
                "findings": {"findings": []},
                "created_at": "2026-05-01T00:00:00+00:00",
                "completed_at": None,
            }
        ]

        body = client.get("/api/v1/scans/", params={"repo_url": REPO_A}).json()

        assert len(body) == 1
        assert body[0]["repo_url"] == REPO_A

    def test_without_repo_url_preserves_existing_behavior(self, client, mock_conn):
        """Regression: no repo_url → no extra WHERE clause, only user_id bound."""
        conn, cur = mock_conn
        cur.fetchall.return_value = []

        client.get("/api/v1/scans/")

        sql_arg, params = cur.execute.call_args.args
        # Old behavior: only user_id param bound — no repo filter.
        assert len(params) == 1
        assert params[0] == USER["id"]