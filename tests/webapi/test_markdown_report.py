"""Tests for markdown report serving — renderer unit tests + endpoint tests.

Covers:
- ``render_findings_markdown`` (the compact/summary table renderer) as a pure
  function over the findings JSON + summary dict (no DB/HTTP/FastAPI).
- Finding Output Unification (PR 3): the ``/scans/{id}/download`` endpoint serves
  the persisted rich ``markdown_report`` byte-identical to ``centynel audit``,
  with ``?summary=1`` and the legacy fallback both returning the compact table.
"""

from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routers.scans as scans_mod
from api.dependencies import get_current_user
from api.routers import scans as scans_router
from api.services.markdown_report import render_findings_markdown


def _findings(*items):
    return {"findings": list(items)}


def _finding(category="Injection", severity="Critical", file_path="src/a.py",
             start_line=10, end_line=12, issue_title="SQLi", **extra):
    f = {
        "category": category,
        "severity": severity,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line,
        "issue_title": issue_title,
    }
    f.update(extra)
    return f


class TestRenderMarkdown:
    def test_has_title_and_summary_section(self):
        md = render_findings_markdown(
            _findings(),
            {"total": 2, "by_severity": {"critical": 1, "warning": 1}, "categories": ["Injection"]},
        )
        assert "# Audit Report" in md
        assert "## Summary" in md
        assert "2" in md  # total findings

    def test_lists_findings_in_table(self):
        md = render_findings_markdown(
            _findings(_finding(), _finding(issue_title="XSS", file_path="src/b.py")),
            {"total": 2, "by_severity": {"critical": 2}, "categories": ["Injection"]},
        )
        assert "## Findings" in md
        assert "SQLi" in md
        assert "XSS" in md
        # table header columns
        assert "Category" in md
        assert "File" in md
        assert "Line" in md

    def test_empty_findings_reports_zero(self):
        md = render_findings_markdown(
            _findings(), {"total": 0, "by_severity": {}, "categories": []},
        )
        assert "0" in md
        assert "## Findings" in md
        # graceful: no finding rows present
        assert "SQLi" not in md

    def test_defensive_missing_keys(self):
        # findings/summary may be None or partial (e.g. failed scans)
        md = render_findings_markdown(None, None)
        assert "# Audit Report" in md
        assert "## Summary" in md


# ── endpoint: download?format=markdown unification (PR 3) ─────────────────────

_USER = {"id": "00000000-0000-0000-0000-000000000001", "email": "t@e", "tier": "free"}
_SCAN_ID = "11111111-1111-1111-1111-111111111111"

# A rich CLI-style report — deliberately distinct from the compact table output
# (the table always starts with "# Audit Report"). Mirrors the content shape the
# spec REQ-R1 requires: findings with evidence, PoC, data_flow_trace, blast_radius,
# and agent attribution.
RICH_REPORT = """# Centynel Security Audit

## 1. SQL Injection — src/a.py:10-12
- **Severity:** Critical
- **Agent:** guardian
- **Evidence:**
    `query = "SELECT * FROM users WHERE id=" + user_input`
- **Proof of Concept:**
    `curl "?id=1 OR 1=1"`
- **Data Flow Trace:**
    request -> params -> query -> db
- **Blast Radius:** full auth bypass
- **Suggested Fix:** parameterize the query.
"""


@pytest.fixture
def _app():
    a = FastAPI()
    a.include_router(scans_router.router, prefix="/api/v1")
    a.dependency_overrides[get_current_user] = lambda: _USER
    return a


@pytest.fixture
def client(_app):
    return TestClient(_app)


@pytest.fixture
def mock_conn():
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    return conn, cur


@pytest.fixture(autouse=True)
def _patch_db(monkeypatch, mock_conn):
    conn, _ = mock_conn
    monkeypatch.setattr(scans_mod, "_get_conn", lambda: conn)
    return mock_conn


def _findings_row(*, markdown_report=None, summary=None, findings=None):
    """Build a scans row exactly as the download endpoint reads it."""
    body = {"findings": findings if findings is not None else [
        {"category": "Injection", "severity": "Critical",
         "file_path": "src/a.py", "start_line": 10, "end_line": 12,
         "issue_title": "SQLi"},
    ]}
    if markdown_report is not None:
        body["markdown_report"] = markdown_report
    return {
        "status": "completed",
        "findings": body,
        "summary": summary if summary is not None else {
            "total": 1, "by_severity": {"critical": 1}, "categories": ["Injection"],
        },
    }


class TestDownloadMarkdownUnification:
    """PR 3: ``?format=markdown`` serves the persisted rich report;
    ``?summary=1`` and the legacy fallback serve the compact table."""

    def test_default_markdown_serves_persisted_rich_report_byte_identical(
        self, client, mock_conn,
    ):
        _, cur = mock_conn
        cur.fetchone.return_value = _findings_row(markdown_report=RICH_REPORT)

        resp = client.get(
            f"/api/v1/scans/{_SCAN_ID}/download", params={"format": "markdown"}
        )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/markdown")
        # Byte-identical to the persisted rich report (no table, no regeneration).
        assert resp.text == RICH_REPORT
        assert "# Audit Report" not in resp.text  # not the compact table
        assert "| # | Category" not in resp.text

    def test_summary_query_returns_compact_table_over_rich_report(
        self, client, mock_conn,
    ):
        _, cur = mock_conn
        row = _findings_row(markdown_report=RICH_REPORT)
        cur.fetchone.return_value = row

        resp = client.get(
            f"/api/v1/scans/{_SCAN_ID}/download",
            params={"format": "markdown", "summary": "1"},
        )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/markdown")
        # summary=1 forces the compact table renderer, ignoring the rich report.
        expected_table = render_findings_markdown(row["findings"], row["summary"])
        assert resp.text == expected_table
        assert resp.text != RICH_REPORT
        assert "# Audit Report" in resp.text
        assert "SQLi" in resp.text

    def test_legacy_scan_without_markdown_report_falls_back_to_table(
        self, client, mock_conn,
    ):
        _, cur = mock_conn
        row = _findings_row()  # no markdown_report key
        cur.fetchone.return_value = row

        resp = client.get(
            f"/api/v1/scans/{_SCAN_ID}/download", params={"format": "markdown"}
        )

        assert resp.status_code == 200
        expected_table = render_findings_markdown(row["findings"], row["summary"])
        assert resp.text == expected_table
        assert "# Audit Report" in resp.text
        assert "SQLi" in resp.text

    def test_empty_markdown_report_falls_back_to_table(self, client, mock_conn):
        _, cur = mock_conn
        row = _findings_row(markdown_report="")
        cur.fetchone.return_value = row

        resp = client.get(
            f"/api/v1/scans/{_SCAN_ID}/download", params={"format": "markdown"}
        )

        assert resp.status_code == 200
        expected_table = render_findings_markdown(row["findings"], row["summary"])
        assert resp.text == expected_table
        assert "# Audit Report" in resp.text

    def test_json_format_unaffected_by_summary_param(self, client, mock_conn):
        _, cur = mock_conn
        findings = {
            "findings": [{"issue_title": "SQLi"}],
            "markdown_report": RICH_REPORT,
        }
        cur.fetchone.return_value = {"status": "completed", "findings": findings}

        resp = client.get(
            f"/api/v1/scans/{_SCAN_ID}/download",
            params={"format": "json", "summary": "1"},
        )

        assert resp.status_code == 200
        assert resp.json() == findings  # summary has no effect on the json branch