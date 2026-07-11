"""Tests for the scan download endpoint — markdown format support (T11).

Auth overridden + psycopg2 mocked. The existing JSON branch is untouched; these
tests cover the new ``format=markdown`` option.
"""

from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.scans as scans_mod
from api.dependencies import get_current_user
from api.routers import scans as scans_router

USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
SCAN_ID = "11111111-1111-1111-1111-111111111111"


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


class TestDownloadMarkdown:
    def test_markdown_format_returns_text_markdown(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "completed",
            "findings": {"findings": [
                {"category": "Injection", "severity": "Critical",
                 "file_path": "src/a.py", "start_line": 10, "end_line": 12,
                 "issue_title": "SQLi"},
            ]},
            "summary": {"total": 1, "by_severity": {"critical": 1},
                        "categories": ["Injection"]},
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "markdown"}
        )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/markdown")
        text = resp.text
        assert "# Audit Report" in text
        assert "SQLi" in text

    def test_markdown_format_when_findings_none(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "completed", "findings": None, "summary": None,
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "markdown"}
        )

        assert resp.status_code == 200
        assert "No findings" in resp.text

    def test_json_format_still_works(self, client, mock_conn):
        conn, cur = mock_conn
        findings = {"findings": [{"issue_title": "SQLi"}]}
        cur.fetchone.return_value = {"status": "completed", "findings": findings}

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "json"}
        )

        assert resp.status_code == 200
        assert resp.json() == findings


class TestDownloadPdf:
    """PDF format support on the existing download endpoint (Phase 1, task 1.6 + test task 4.4)."""

    def test_pdf_format_returns_application_pdf(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "completed",
            "findings": {"findings": [
                {"category": "Injection", "severity": "Critical",
                 "file_path": "src/a.py", "start_line": 10, "end_line": 12,
                 "issue_title": "SQLi"},
            ]},
            "summary": {"total": 1, "by_severity": {"critical": 1}, "categories": ["Injection"]},
            "repo_url": "https://github.com/owner/repo",
            "created_at": "2026-07-11T14:30:00+00:00",
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "pdf"}
        )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/pdf")
        assert resp.headers["content-disposition"].startswith("attachment")
        assert "scan-" in resp.headers["content-disposition"]
        # magic bytes
        assert resp.content[:5] == b"%PDF-"

    def test_pdf_format_rejected_for_running_scan(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "running",
            "findings": None,
            "summary": None,
            "repo_url": "https://github.com/owner/repo",
            "created_at": "2026-07-11T14:30:00+00:00",
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "pdf"}
        )

        assert resp.status_code == 400
        assert resp.json()["detail"] == "Scan not completed"

    def test_pdf_format_rejected_for_pending_scan(self, client, mock_conn):
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "pending",
            "findings": None,
            "summary": None,
            "repo_url": "https://github.com/owner/repo",
            "created_at": "2026-07-11T14:30:00+00:00",
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "pdf"}
        )

        assert resp.status_code == 400
        assert resp.json()["detail"] == "Scan not completed"

    def test_pdf_format_when_findings_none(self, client, mock_conn):
        """Completed scan with no findings should still produce a valid PDF."""
        conn, cur = mock_conn
        cur.fetchone.return_value = {
            "status": "completed",
            "findings": None,
            "summary": None,
            "repo_url": "https://github.com/owner/repo",
            "created_at": "2026-07-11T14:30:00+00:00",
        }

        resp = client.get(
            f"/api/v1/scans/{SCAN_ID}/download", params={"format": "pdf"}
        )

        assert resp.status_code == 200
        assert resp.content[:5] == b"%PDF-"