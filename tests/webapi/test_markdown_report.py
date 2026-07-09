"""Tests for the markdown report renderer used by the scan download endpoint.

The renderer is a pure function over the findings JSON + summary dict so it can
be tested without DB/HTTP/FastAPI.
"""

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