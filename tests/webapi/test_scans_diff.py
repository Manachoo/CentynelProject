"""Tests for the scan diff endpoint (GET /api/v1/scans/{id}/diff?compare=...).

Auth is overridden and psycopg2 is mocked so no Postgres is required. Rows come
back as RealDictCursor dicts. ``finding_fingerprints`` may be a parsed list
(registered JSONB loader) or a raw JSON string (default psycopg2); the endpoint
normalizes both.
"""

from unittest.mock import MagicMock
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.scans as scans_mod
from api.dependencies import get_current_user
from api.routers import scans as scans_router
from api.services.fingerprints import build_fingerprint_index

USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
SCAN_NEW = "11111111-1111-1111-1111-111111111111"
SCAN_OLD = "22222222-2222-2222-2222-222222222222"


def _index(*findings):
    return build_fingerprint_index({"findings": list(findings)})


def _fp(category="Injection", file_path="src/a.py", issue_title="SQLi", **extra):
    f = {"category": category, "file_path": file_path, "issue_title": issue_title,
         "start_line": 1, "end_line": 2}
    f.update(extra)
    return f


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


class TestScanDiff:
    def test_returns_new_resolved_persisted_buckets(self, client, mock_conn):
        conn, cur = mock_conn
        sqli = _fp(issue_title="SQLi")
        xss = _fp(issue_title="XSS", file_path="src/b.py")
        leak = _fp(issue_title="Leak", file_path="src/c.py")
        cur.fetchall.return_value = [
            {"id": UUID(SCAN_NEW), "finding_fingerprints": _index(sqli, xss)},
            {"id": UUID(SCAN_OLD), "finding_fingerprints": _index(sqli, leak)},
        ]

        resp = client.get(f"/api/v1/scans/{SCAN_NEW}/diff", params={"compare": SCAN_OLD})

        assert resp.status_code == 200
        diff = resp.json()
        assert {e["issue_title"] for e in diff["new"]} == {"XSS"}
        assert {e["issue_title"] for e in diff["resolved"]} == {"Leak"}
        assert {e["issue_title"] for e in diff["persisted"]} == {"SQLi"}

    def test_404_when_compare_scan_missing(self, client, mock_conn):
        conn, cur = mock_conn
        # only the path scan exists
        cur.fetchall.return_value = [
            {"id": UUID(SCAN_NEW), "finding_fingerprints": _index()},
        ]

        resp = client.get(f"/api/v1/scans/{SCAN_NEW}/diff", params={"compare": SCAN_OLD})

        assert resp.status_code == 404

    def test_404_when_both_scans_missing(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = []

        resp = client.get(f"/api/v1/scans/{SCAN_NEW}/diff", params={"compare": SCAN_OLD})

        assert resp.status_code == 404

    def test_normalizes_json_string_fingerprints(self, client, mock_conn):
        import json

        conn, cur = mock_conn
        sqli = _fp(issue_title="SQLi")
        # fingerprints stored as raw JSON strings (default psycopg2 JSONB read)
        cur.fetchall.return_value = [
            {"id": UUID(SCAN_NEW), "finding_fingerprints": json.dumps(_index(sqli))},
            {"id": UUID(SCAN_OLD), "finding_fingerprints": json.dumps(_index(sqli))},
        ]

        resp = client.get(f"/api/v1/scans/{SCAN_NEW}/diff", params={"compare": SCAN_OLD})

        assert resp.status_code == 200
        diff = resp.json()
        assert len(diff["persisted"]) == 1
        assert diff["new"] == [] and diff["resolved"] == []

    def test_missing_fingerprints_treated_as_empty(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchall.return_value = [
            {"id": UUID(SCAN_NEW), "finding_fingerprints": None},
            {"id": UUID(SCAN_OLD), "finding_fingerprints": None},
        ]

        resp = client.get(f"/api/v1/scans/{SCAN_NEW}/diff", params={"compare": SCAN_OLD})

        assert resp.status_code == 200
        diff = resp.json()
        assert diff == {"new": [], "resolved": [], "persisted": []}