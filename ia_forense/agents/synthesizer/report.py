"""Synthesizer report generator.

Aggregates, deduplicates, and prioritizes findings from all specialist
agents into a final Markdown report sorted by blast radius.
"""

from __future__ import annotations

from typing import List

from ia_forense.models.schema import AuditFinding


def deduplicate(findings: List[AuditFinding]) -> List[AuditFinding]:
    """Remove duplicate findings, keeping the one with the highest blast_radius.

    Findings are considered duplicates if they share the same
    ``category``, the same ``file_path``, and have overlapping line ranges
    (i.e. ``max(start_line_a, start_line_b) <= min(end_line_a, end_line_b)``).

    Args:
        findings: Raw findings from all specialist agents.

    Returns:
        Deduplicated list, preserving the entry with the highest blast_radius
        for each duplicate group.
    """
    if not findings:
        return []

    unique: list[AuditFinding] = []

    blast_radius_weights = {"Systemic": 3, "Modular": 2, "Isolated": 1}

    for finding in findings:
        overlap_index = -1
        for i, existing in enumerate(unique):
            if (finding.category == existing.category and
                finding.file_path == existing.file_path):
                # Check for line overlap
                if max(finding.start_line, existing.start_line) <= min(finding.end_line, existing.end_line):
                    overlap_index = i
                    break

        if overlap_index != -1:
            # Overlap found, keep the one with higher blast radius
            existing = unique[overlap_index]
            if blast_radius_weights[finding.blast_radius] > blast_radius_weights[existing.blast_radius]:
                unique[overlap_index] = finding
        else:
            unique.append(finding)

    return unique


def sort_by_blast_radius(findings: List[AuditFinding]) -> List[AuditFinding]:
    """Sort findings by blast_radius in descending order (highest first)."""
    blast_radius_weights = {"Systemic": 3, "Modular": 2, "Isolated": 1}
    return sorted(findings, key=lambda f: blast_radius_weights[f.blast_radius], reverse=True)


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
        lines.append(f"## {i}. {finding.issue_title} ({finding.category})\n")
        lines.append(f"**Severity**: {finding.severity}")
        lines.append(f"**Blast Radius**: {finding.blast_radius}\n")
        lines.append(f"**Location**: `{finding.file_path}` (Lines {finding.start_line}-{finding.end_line})\n\n")

        lines.append(f"**Evidence**:\n{finding.evidence}\n\n")

        if finding.proof_of_concept:
            lines.append(f"**Proof of Concept**:\n{finding.proof_of_concept}\n\n")

        if finding.data_flow_trace:
            lines.append(f"**Data Flow Trace**:\n{finding.data_flow_trace}\n\n")

        lines.append(f"**Suggested Fix**:\n```python\n{finding.suggested_fix}\n```\n")
        lines.append("---\n")

    return "\n".join(lines)
