"""Tests for the PDF report renderer used by the scan download endpoint.

The renderer is a pure function over the findings JSON + summary dict + scan
metadata. Pure function → unit testable without DB / HTTP / FastAPI. Mirrors
the strategy of ``test_markdown_report.py``.

Covers two layers:

- MRI / validity tasks (PR 1‒3): the renderer produces a valid PDF (magic
  bytes ``%PDF-``), reflects its input data, and stays defensive against
  ``None``/empty inputs.
- Enrichment tasks (Finding Output Unification, PR 4): the renderer emits all
  10 fields the web UI shows, applies the per-field line caps from design D5,
  and degrades gracefully for legacy findings that predate agent/origin
  attribution.

Because fpdf2 2.8.7 compresses content streams (FlateDecode) the rendered text
is not searchable in the raw bytes; the enrichment tests decompress the
streams with the stdlib ``zlib`` and lift the literal text operands of the
show operators (see ``_extract_pdf_text``). No extra dependency required.
"""

import re
import zlib
from datetime import datetime, timezone

import pytest

from api.services.pdf_report import (
    MAX_DATA_FLOW_TRACE_LINES,
    MAX_EVIDENCE_LINES,
    MAX_FIX_LINES_COUNT,
    MAX_PROOF_OF_CONCEPT_LINES,
    _provenance_line,
    _truncate_lines,
    render_findings_pdf,
)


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


# ── Enrichment (Finding Output Unification, PR 4) ──────────────────────────
#
# fpdf2 2.8.7 compresses content streams (FlateDecode), so the search target
# strings are not visible in the raw PDF bytes. ``_extract_pdf_text`` zlib-
# decompresses every stream and lifts the literal text operands of the show
# operators. This is a *test-only* reader tailored to our own core-font
# output (ASCII fixtures) — it is not a general PDF text extractor.

_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_PDF_LIT_RE = re.compile(rb"\((?:[^()\\]|\\.)*\)")


def _extract_pdf_text(data: bytes) -> str:
    """Decompress FlateDecode streams and concatenate literal text strings."""
    chunks: list[bytes] = []
    for m in _PDF_STREAM_RE.finditer(bytes(data)):
        try:
            dec = zlib.decompress(m.group(1))
        except zlib.error:
            continue
        for s in _PDF_LIT_RE.finditer(dec):
            lit = s.group(0)[1:-1]
            lit = (lit.replace(rb"\\", b"\\")
                     .replace(rb"\(", b"(")
                     .replace(rb"\)", b")"))
            chunks.append(lit)
    return b"\n".join(chunks).decode("latin-1", "replace")


def _full_finding(**over: object) -> dict:
    """A finding populating all 10 fields shown by the web UI."""
    base: dict = {
        "category": "Injection",
        "severity": "Critical",
        "file_path": "src/vulnerable.py",
        "start_line": 10,
        "end_line": 20,
        "issue_title": "Unsanitized SQL query",
        "evidence": "User input reaches the database without parameterization.",
        "proof_of_concept": "Sending a crafted payload bypasses the auth check.",
        "data_flow_trace": "request.params.q -> controller -> query.raw",
        "suggested_fix": "Use a parameterized query with bound inputs.",
        "agent": "guardian",
        "origin": "semgrep",
        "blast_radius": "Systemic",
    }
    base.update(over)
    return base


class TestFieldCapsMatchDesignD5:
    """Task 4.3 — lock the per-field caps to the design-mandated values
    so an accidental change is caught rather than silently shrinking reports."""

    def test_caps(self):
        assert MAX_EVIDENCE_LINES == 12
        assert MAX_PROOF_OF_CONCEPT_LINES == 8
        assert MAX_DATA_FLOW_TRACE_LINES == 10
        assert MAX_FIX_LINES_COUNT == 30


class TestTruncateLinesHelper:
    """Task 4.2 — ``_truncate_lines`` is the single per-field cap helper."""

    def test_empty_or_none_returns_empty(self):
        assert _truncate_lines("", 5) == ""
        assert _truncate_lines(None, 5) == ""  # data_flow_trace may be None

    def test_within_cap_returned_unchanged(self):
        s = "a\nb\nc"
        assert _truncate_lines(s, 5) == s

    def test_exact_cap_no_marker(self):
        s = "\n".join(f"L{i}" for i in range(1, 6))
        assert _truncate_lines(s, 5) == s
        assert "(truncated)" not in _truncate_lines(s, 5)

    @pytest.mark.parametrize("cap", [
        MAX_EVIDENCE_LINES,
        MAX_PROOF_OF_CONCEPT_LINES,
        MAX_DATA_FLOW_TRACE_LINES,
        MAX_FIX_LINES_COUNT,
    ])
    def test_over_cap_keeps_first_n_lines_and_marks_truncation(self, cap):
        s = "\n".join(f"L{i}" for i in range(1, cap + 2))  # cap + 1 lines
        out = _truncate_lines(s, cap)
        assert out.endswith("\n... (truncated)")
        assert f"L{cap}" in out          # last kept line kept
        assert f"L{cap + 1}" not in out  # first dropped line gone


class TestProvenanceLineHelper:
    """Task 4.1 helper — agent / origin / blast_radius badges."""

    def test_all_three_present(self):
        f = {"agent": "guardian", "origin": "semgrep", "blast_radius": "Systemic"}
        assert _provenance_line(f) == (
            "agent: guardian  |  origin: semgrep  |  blast radius: Systemic"
        )

    def test_agent_only(self):
        assert _provenance_line({"agent": "hunter"}) == "agent: hunter"

    def test_legacy_finding_emits_empty_row(self):
        assert _provenance_line({}) == ""
        assert _provenance_line(
            {"agent": None, "origin": None, "blast_radius": None}
        ) == ""

    def test_order_is_constant_regardless_of_input_order(self):
        f = {"blast_radius": "Modular", "origin": "trivy", "agent": "inquisitor"}
        assert _provenance_line(f) == (
            "agent: inquisitor  |  origin: trivy  |  blast radius: Modular"
        )


class TestPdfRendersAllTenFields:
    """Task 4.1 — every field the web UI shows is present in the PDF."""

    def test_all_fields_present_per_finding(self):
        data = render_findings_pdf(
            _findings(_full_finding()), SUMMARY, REPO_URL, SCAN_DATE
        )
        text = _extract_pdf_text(data)
        assert bytes(data[:5]) == b"%PDF-"
        # severity badge + title
        assert "[Critical]" in text
        assert "Unsanitized" in text
        # file path + line range
        assert "vulnerable.py" in text
        assert "L10-L20" in text
        # provenance badges
        assert "guardian" in text
        assert "semgrep" in text
        assert "Systemic" in text
        # body fields — labels + a unique value token each
        assert "Evidence:" in text
        assert "parameterization" in text
        assert "Proof of Concept:" in text
        assert "bypasses" in text
        assert "Data Flow Trace:" in text
        assert "controller" in text
        assert "Suggested fix:" in text
        assert "bound" in text

    def test_findings_block_grows_when_enriched(self):
        """Adding the new fields must produce more bytes than the stripped
        layout — guards against a silent regression to the old 4-field form."""
        bare = render_findings_pdf(
            _findings(_finding()), SUMMARY, REPO_URL, SCAN_DATE
        )
        full = render_findings_pdf(
            _findings(_full_finding()), SUMMARY, REPO_URL, SCAN_DATE
        )
        assert len(full) > len(bare)


class TestPdfFieldCaps:
    """Tasks 4.3 / 4.4 — per-field truncation inside the rendered PDF."""

    @pytest.mark.parametrize("field,cap,prefix", [
        ("evidence", MAX_EVIDENCE_LINES, "ev"),
        ("proof_of_concept", MAX_PROOF_OF_CONCEPT_LINES, "poc"),
        ("data_flow_trace", MAX_DATA_FLOW_TRACE_LINES, "dft"),
        ("suggested_fix", MAX_FIX_LINES_COUNT, "fix"),
    ])
    def test_over_cap_field_is_truncated_with_marker(self, field, cap, prefix):
        lines = [f"{prefix}{i}" for i in range(1, cap + 2)]  # cap + 1 lines
        finding = _finding(issue_title="OverCap", **{field: "\n".join(lines)})
        text = _extract_pdf_text(
            render_findings_pdf(_findings(finding), SUMMARY, REPO_URL, SCAN_DATE)
        )
        assert f"{prefix}{cap}" in text          # last kept line kept
        assert f"{prefix}{cap + 1}" not in text  # first dropped line gone
        assert "... (truncated)" in text

    def test_within_cap_fields_render_no_marker(self):
        finding = _finding(
            issue_title="WithinCap",
            evidence="\n".join(f"ev{i}" for i in range(1, MAX_EVIDENCE_LINES + 1)),
            proof_of_concept="\n".join(
                f"pc{i}" for i in range(1, MAX_PROOF_OF_CONCEPT_LINES + 1)
            ),
            data_flow_trace="\n".join(
                f"tr{i}" for i in range(1, MAX_DATA_FLOW_TRACE_LINES + 1)
            ),
            suggested_fix="\n".join(
                f"fx{i}" for i in range(1, MAX_FIX_LINES_COUNT + 1)
            ),
        )
        text = _extract_pdf_text(
            render_findings_pdf(_findings(finding), SUMMARY, REPO_URL, SCAN_DATE)
        )
        assert "... (truncated)" not in text
        assert f"ev{MAX_EVIDENCE_LINES}" in text
        assert f"fx{MAX_FIX_LINES_COUNT}" in text


class TestPdfLegacyBackwardCompat:
    """Task 4.1 / 4.4 — findings predating agent/origin attribution and
    data_flow_trace-exempt categories render without those optional rows."""

    def test_missing_attribution_and_trace_are_omitted_not_crashed(self):
        finding = _finding(
            category="Cryptographic Failure",  # data_flow_trace-exempt
            issue_title="WeakHash",
            evidence="MD5 is used for password hashing.",
            proof_of_concept="Collide two chosen-prefix messages.",
            suggested_fix="Switch to bcrypt or argon2.",
            # no agent / origin / blast_radius / data_flow_trace
        )
        data = render_findings_pdf(_findings(finding), SUMMARY, REPO_URL, SCAN_DATE)
        text = _extract_pdf_text(data)

        assert bytes(data[:5]) == b"%PDF-"          # still a valid PDF
        # Optional provenance / trace rows are skipped, not printed empty.
        assert "agent:" not in text
        assert "origin:" not in text
        assert "blast radius:" not in text
        assert "Data Flow Trace:" not in text
        # Required body fields still render.
        assert "Evidence:" in text
        assert "Proof of Concept:" in text
        assert "Suggested fix:" in text

    def test_explicit_none_attribution_omits_badges(self):
        finding = _full_finding(
            agent=None, origin=None, blast_radius=None, data_flow_trace=None,
        )
        text = _extract_pdf_text(
            render_findings_pdf(_findings(finding), SUMMARY, REPO_URL, SCAN_DATE)
        )
        assert "agent:" not in text
        assert "origin:" not in text
        assert "blast radius:" not in text
        assert "Data Flow Trace:" not in text
        # The rest of the finding still renders.
        assert "Evidence:" in text
        assert "Unsanitized" in text