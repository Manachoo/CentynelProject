"""Tests for the PDF report renderer used by the scan download endpoint.

The renderer is a pure function over the findings JSON + summary dict + scan
metadata. Pure function → unit testable without DB / HTTP / FastAPI. Mirrors
the strategy of ``test_markdown_report.py``.

Covers testing task 4.1: verify the renderer produces a valid PDF (magic
bytes ``%PDF-``).
"""

from datetime import datetime, timezone

import pytest

from api.services.pdf_report import render_findings_pdf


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


def _findings(*items):
    return {"findings": list(items)}


SCAN_DATE = datetime(2026, 7, 11, 14, 30, tzinfo=timezone.utc)
REPO_URL = "https://github.com/owner/repo"
SUMMARY = {
    "total": 2,
    "by_severity": {"critical": 1, "warning": 1, "suggestion": 0},
    "categories": ["Injection"],
}


class TestPdfIsValid:
    def test_returns_bytes_starting_with_pdf_magic(self):
        data = render_findings_pdf(
            _findings(_finding()),
            SUMMARY,
            REPO_URL,
            SCAN_DATE,
        )
        assert isinstance(data, (bytes, bytearray))
        assert bytes(data[:5]) == b"%PDF-"

    def test_empty_findings_still_valid_pdf(self):
        data = render_findings_pdf(
            _findings(),
            {"total": 0, "by_severity": {}, "categories": []},
            REPO_URL,
            SCAN_DATE,
        )
        assert bytes(data[:5]) == b"%PDF-"

    def test_none_inputs_still_valid_pdf(self):
        """Defensive against failed scans with no findings/summary."""
        data = render_findings_pdf(None, None, REPO_URL, SCAN_DATE)
        assert bytes(data[:5]) == b"%PDF-"

    def test_produces_non_trivial_pdf_size(self):
        data = render_findings_pdf(
            _findings(_finding(), _finding(issue_title="XSS", file_path="src/b.py")),
            SUMMARY,
            REPO_URL,
            SCAN_DATE,
        )
        # A real multi-page PDF is comfortably larger than a trivial stub.
        assert len(data) > 500


class TestPdfContentReflectsData:
    def test_findings_make_pdf_larger_than_empty(self):
        """Rendering findings must produce more bytes than an empty report."""
        empty = render_findings_pdf(
            _findings(), {"total": 0}, REPO_URL, SCAN_DATE
        )
        full = render_findings_pdf(
            _findings(_finding(issue_title="SQLi"), _finding(issue_title="XSS")),
            SUMMARY,
            REPO_URL,
            SCAN_DATE,
        )
        assert len(full) > len(empty)

    def test_different_repo_urls_produce_different_pdfs(self):
        """The repo URL appears in the header, so different URLs differ."""
        a = render_findings_pdf(
            _findings(_finding()), SUMMARY, "https://github.com/a/repo", SCAN_DATE
        )
        b = render_findings_pdf(
            _findings(_finding()), SUMMARY, "https://github.com/b/repo", SCAN_DATE
        )
        assert a != b

    def test_many_findings_across_categories_produces_valid_pdf(self):
        """Stress: multiple categories should not crash the renderer."""
        findings = _findings(
            _finding(category="Injection", severity="Critical"),
            _finding(category="Cryptographic Failure", severity="Warning"),
            _finding(category="Accessibility", severity="Suggestion"),
        )
        data = render_findings_pdf(
            findings,
            {"total": 3, "by_severity": {"critical": 1, "warning": 1, "suggestion": 1},
             "categories": ["Injection", "Cryptographic Failure", "Accessibility"]},
            REPO_URL,
            SCAN_DATE,
        )
        assert bytes(data[:5]) == b"%PDF-"
        assert len(data) > 500