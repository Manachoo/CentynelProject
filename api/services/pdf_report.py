"""PDF report renderer — turns a FindingsList JSON + summary + scan metadata
into a downloadable PDF audit report via fpdf2.

Pure function: easy to test without DB/HTTP. The scan download endpoint calls
this when ``format=pdf`` is requested.

Layout (A4 portrait):
    ┌─ Header: repo URL (mono), scan date, scan id
    ├─ Summary: total / critical / warning / suggestion
    ├─ Findings: grouped by category, one bullet block per finding
    │     [severity] title
    │     file: path (Lstart-Lend)
    │     suggested fix: <multi-line, truncated to 30 lines>
    └─ Footer: "Generated YYYY-MM-DD by IA Forense"
"""

from datetime import datetime
from typing import Any

from fpdf import FPDF

PAGE_WIDTH = 210.0  # A4 portrait, mm
MARGIN = 10.0
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN

MAX_FIX_LINES_COUNT = 30
TRUNCATION_NOTE = "... (truncated)"


def _extract_findings(findings_json: Any) -> list[dict]:
    """Pull the ``findings`` array out of the FindingsList JSON, defensively."""
    findings = (
        findings_json.get("findings") if isinstance(findings_json, dict) else None
    ) or []
    return list(findings)


def _summary_total(summary: Any, fallback_count: int) -> int:
    summary = summary or {}
    total = summary.get("total")
    if isinstance(total, (int, float)):
        return int(total)
    return fallback_count


def _severity_count(summary: Any, key: str) -> int:
    summary = summary or {}
    by_severity = summary.get("by_severity") or {}
    value = by_severity.get(key)
    if isinstance(value, (int, float)):
        return int(value)
    return 0


def _line_range(f: dict) -> str:
    start = f.get("start_line")
    end = f.get("end_line")
    if start and end and str(start) != str(end):
        return f"L{start}-L{end}"
    return f"L{start}" if start else ""


def _truncate_fix(text: str) -> str:
    """Clip long suggested_fix strings to MAX_FIX_LINES_COUNT lines."""
    if not text:
        return ""
    lines = str(text).splitlines()
    if len(lines) <= MAX_FIX_LINES_COUNT:
        return text
    return "\n".join(lines[:MAX_FIX_LINES_COUNT]) + f"\n{TRUNCATION_NOTE}"


def _group_by_category(findings: list[dict]) -> list[tuple[str, list[dict]]]:
    """Group findings preserving first-seen category order."""
    order: list[str] = []
    buckets: dict[str, list[dict]] = {}
    for f in findings:
        cat = f.get("category") or "Uncategorized"
        if cat not in buckets:
            order.append(cat)
            buckets[cat] = []
        buckets[cat].append(f)
    return [(cat, buckets[cat]) for cat in order]


def _format_scan_date(scan_date: Any) -> str:
    if isinstance(scan_date, datetime):
        return scan_date.strftime("%Y-%m-%d %H:%M UTC")
    return str(scan_date) if scan_date else "N/A"


def render_findings_pdf(
    findings_json: dict[str, Any] | None,
    summary: dict[str, Any] | None,
    repo_url: str,
    scan_date: Any,
) -> bytes:
    """Render a FindingsList JSON + summary + scan metadata as a PDF byte string.

    Defensive against missing/None inputs (failed scans with no findings).
    """
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=MARGIN)
    pdf.add_page()

    # ── Header ────────────────────────────────────────────────────────────────
    pdf.set_font("helvetica", style="B", size=18)
    pdf.cell(CONTENT_WIDTH, 12, "Audit Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("courier", size=10)
    pdf.cell(CONTENT_WIDTH, 6, str(repo_url), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("helvetica", size=10)
    pdf.cell(CONTENT_WIDTH, 6, f"Scan date: {_format_scan_date(scan_date)}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.set_draw_color(200, 200, 200)
    y_before = pdf.get_y()
    pdf.line(MARGIN, y_before, MARGIN + CONTENT_WIDTH, y_before)
    pdf.ln(3)

    # ── Summary ───────────────────────────────────────────────────────────────
    findings = _extract_findings(findings_json)
    total = _summary_total(summary, len(findings))
    critical = _severity_count(summary, "critical")
    warning = _severity_count(summary, "warning")
    suggestion = _severity_count(summary, "suggestion")

    pdf.set_font("helvetica", style="B", size=13)
    pdf.cell(CONTENT_WIDTH, 8, "Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("helvetica", size=11)
    pdf.cell(CONTENT_WIDTH, 6, f"Total findings: {total}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.cell(CONTENT_WIDTH / 2, 6, f"Critical: {critical}")
    pdf.cell(CONTENT_WIDTH / 2, 6, f"Warning: {warning}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(CONTENT_WIDTH, 6, f"Suggestion: {suggestion}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    y_before = pdf.get_y()
    pdf.line(MARGIN, y_before, MARGIN + CONTENT_WIDTH, y_before)
    pdf.ln(3)

    # ── Findings ──────────────────────────────────────────────────────────────
    pdf.set_font("helvetica", style="B", size=13)
    pdf.cell(CONTENT_WIDTH, 8, f"Findings ({total})", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    if not findings:
        pdf.set_font("helvetica", style="I", size=10)
        pdf.multi_cell(CONTENT_WIDTH, 6, "No findings.")
    else:
        for category, group in _group_by_category(findings):
            pdf.set_font("helvetica", style="B", size=11)
            pdf.cell(
                CONTENT_WIDTH, 7, f"{category} ({len(group)})",
                new_x="LMARGIN", new_y="NEXT",
            )
            for f in group:
                pdf.set_font("helvetica", style="B", size=10)
                severity = f.get("severity", "")
                title = f.get("issue_title", "")
                pdf.cell(CONTENT_WIDTH, 6, f"[{severity}] {title}",
                         new_x="LMARGIN", new_y="NEXT")
                pdf.set_font("courier", size=9)
                line_range = _line_range(f)
                file_line = f"file: {f.get('file_path', '')} ({line_range})"
                pdf.multi_cell(CONTENT_WIDTH, 5, file_line)
                suggested_fix = _truncate_fix(f.get("suggested_fix", ""))
                if suggested_fix:
                    pdf.set_font("courier", size=9)
                    pdf.multi_cell(CONTENT_WIDTH, 5, f"Suggested fix:\n{suggested_fix}")
                pdf.ln(1)
            pdf.ln(1)

    # ── Footer ────────────────────────────────────────────────────────────────
    pdf.ln(4)
    pdf.set_draw_color(200, 200, 200)
    y_before = pdf.get_y()
    pdf.line(MARGIN, y_before, MARGIN + CONTENT_WIDTH, y_before)
    pdf.ln(2)
    pdf.set_font("helvetica", style="I", size=9)
    generated_date = datetime.now().strftime("%Y-%m-%d")
    pdf.cell(
        CONTENT_WIDTH, 5,
        f"Generated {generated_date} by IA Forense",
        new_x="LMARGIN", new_y="NEXT",
    )

    return bytes(pdf.output())