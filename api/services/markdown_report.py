"""Markdown report renderer — turns a FindingsList JSON + summary into a
human-readable markdown audit report.

Pure function: easy to test without DB/HTTP. The scan download endpoint calls
this when ``format=markdown`` is requested.
"""

from typing import Any


def render_findings_markdown(
    findings_json: dict[str, Any] | None, summary: dict[str, Any] | None
) -> str:
    """Render a FindingsList JSON + summary dict as a markdown string.

    Defensive against missing/None inputs (e.g. failed scans with no findings).
    """
    findings = (
        findings_json.get("findings") if isinstance(findings_json, dict) else None
    ) or []
    summary = summary or {}
    total = summary.get("total", len(findings))
    by_severity = summary.get("by_severity", {}) or {}
    categories = summary.get("categories", []) or []

    lines: list[str] = ["# Audit Report", "", "## Summary", ""]
    lines.append(f"- **Total findings:** {total}")
    if by_severity:
        sev_parts = [f"{sev}: {n}" for sev, n in by_severity.items() if n]
        if sev_parts:
            lines.append(f"- **By severity:** {', '.join(sev_parts)}")
    if categories:
        lines.append(f"- **Categories:** {', '.join(categories)}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")

    if not findings:
        lines.append("_No findings._")
        return "\n".join(lines)

    lines.append("| # | Category | Severity | File | Line | Title |")
    lines.append("|---|----------|----------|------|------|-------|")
    for i, f in enumerate(findings, start=1):
        category = f.get("category", "") or ""
        severity = f.get("severity", "") or ""
        file_path = f.get("file_path", "") or ""
        start = f.get("start_line", "")
        end = f.get("end_line", "")
        line_range = f"{start}-{end}" if (start and end and str(start) != str(end)) else start
        title = (f.get("issue_title", "") or "").replace("|", "\\|")
        lines.append(
            f"| {i} | {category} | {severity} | {file_path} | {line_range} | {title} |"
        )

    return "\n".join(lines)