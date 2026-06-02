"""Synthesizer report generator.

Aggregates, deduplicates, and prioritizes findings from all specialist
agents into a final Markdown report sorted by blast radius.
"""

from __future__ import annotations

from typing import List

from src.models.schema import AuditFinding


def deduplicate(findings: List[AuditFinding]) -> List[AuditFinding]:
    """Remove duplicate findings, keeping the one with the highest blast_radius.

    Two findings are considered duplicates when they share the same
    ``vulnerability_type`` **and** the same primary trace location
    (``file_path`` + ``line_number`` of the first ``DataFlowTrace`` step).

    Args:
        findings: Raw findings from all specialist agents.

    Returns:
        Deduplicated list, preserving the entry with the highest blast_radius
        for each duplicate group.
    """
    if not findings:
        return []

    unique: dict[tuple, AuditFinding] = {}

    for finding in findings:
        if finding.data_flow_trace:
            primary = finding.data_flow_trace[0]
            key = (finding.vulnerability_type, primary.file_path, primary.line_number)
        else:
            key = (finding.vulnerability_type, "unknown", 0)

        if key not in unique or finding.blast_radius > unique[key].blast_radius:
            unique[key] = finding

    return list(unique.values())


def sort_by_blast_radius(findings: List[AuditFinding]) -> List[AuditFinding]:
    """Sort findings by blast_radius in descending order (highest first).

    Args:
        findings: List of findings to sort.

    Returns:
        New list sorted by blast_radius descending.
    """
    return sorted(findings, key=lambda f: f.blast_radius, reverse=True)


def generate_report(findings: List[AuditFinding]) -> str:
    """Generate a Markdown security audit report from raw findings.

    The report:
    1. Deduplicates findings (keeping highest blast_radius).
    2. Sorts by blast_radius descending.
    3. Formats each finding with data flow trace, PoC, and remediation.

    Args:
        findings: Raw findings from all specialist agents.

    Returns:
        Markdown-formatted audit report string.
    """
    raw_count = len(findings)
    deduped = deduplicate(findings)
    sorted_findings = sort_by_blast_radius(deduped)

    if not sorted_findings:
        return "# Security Audit Report\n\nNo vulnerabilities found.\n"

    lines: list[str] = []
    lines.append("# Security Audit Report\n")

    if raw_count != len(deduped):
        lines.append(
            f"**Total findings**: {len(deduped)} "
            f"(after deduplication from {raw_count} raw)\n"
        )
    else:
        lines.append(f"**Total findings**: {len(deduped)}\n")

    lines.append("---\n")

    for i, finding in enumerate(sorted_findings, 1):
        lines.append(f"## {i}. {finding.vulnerability_type}\n")
        lines.append(f"**Severity**: {finding.severity}")
        lines.append(f"**Blast Radius**: {finding.blast_radius}/10\n")

        # Data flow trace
        lines.append("**Data Flow Trace**:\n")
        for j, trace in enumerate(finding.data_flow_trace, 1):
            lines.append(f"{j}. {trace.description}")
            lines.append(f"   - `{trace.file_path}:{trace.line_number}`")
            lines.append(f"   ```python")
            lines.append(f"   {trace.code_snippet}")
            lines.append(f"   ```\n")

        # Proof of concept
        lines.append(f"**Proof of Concept**: {finding.logical_poc}\n")

        # Remediation
        lines.append(f"**Remediation**: {finding.remediation}\n")

        lines.append("---\n")

    return "\n".join(lines)
