"""Synthesizer report generator.

Aggregates, deduplicates, and prioritizes findings from all specialist
agents into a final Markdown report sorted by blast radius.

Supports both deterministic dedup (default) and LLM-powered semantic
deduplication that merges findings sharing the same root cause.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from typing import Any, Dict, List, Optional

from langchain_core.language_models import BaseChatModel

from ia_forense.models.schema import AuditFinding, FindingsList

logger = logging.getLogger(__name__)

# Shared weight mapping used by deduplicate, sort_by_blast_radius, and semantic dedup.
BLAST_RADIUS_WEIGHTS: dict[str, int] = {"Systemic": 3, "Modular": 2, "Isolated": 1}

# Maximum character length for data_flow_trace before truncation.
_MAX_TRACE_LEN = 2000

# ---------------------------------------------------------------------------
# Semantic merge prompts
# ---------------------------------------------------------------------------

MERGE_SYSTEM_PROMPT = """\
You are a security audit finding merger. Your task is to analyze a group of \
findings that share the same file and category, and merge those that describe \
the same root cause into a single consolidated finding.

You MUST follow these 5 merge rules strictly:

1. **Structured Markdown Evidence**: The merged `evidence` field MUST use \
structured Markdown with `### Perspective: {{source_agent}}` headers for each \
source finding. Never concatenate evidence as plain text.

2. **Line Range from Most Critical Source**: The merged `line_range` \
(`start_line`, `end_line`) MUST be taken from the source finding with the \
highest severity. Do NOT union or widen line ranges.

3. **Unified Suggested Fix**: The merged `suggested_fix` MUST be a single \
synthesis addressing the root cause, NOT a concatenation of individual patches.

4. **Synthesized Issue Title**: The merged `issue_title` MUST be a single \
title describing the root cause, not a compound of source titles.

5. **Positional Numbering**: Output findings use sequential numbering. \
No duplicate identifiers are permitted.

If findings in the group describe genuinely different root causes, keep them \
as separate findings. Only merge findings that share the same underlying issue.

Return your result as a JSON object with a `findings` array. Each finding must \
conform to the AuditFinding schema with all required fields populated.\
"""

MERGE_HUMAN_PROMPT = """\
Merge the following findings that share the same file ({file_path}) and \
category ({category}).

Apply the 5 merge rules from the system prompt. Return a FindingsList with \
the merged (and/or preserved) findings.

## Findings to merge

{findings_json}\
"""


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
            if BLAST_RADIUS_WEIGHTS[finding.blast_radius] > BLAST_RADIUS_WEIGHTS[existing.blast_radius]:
                unique[overlap_index] = finding
        else:
            unique.append(finding)

    return unique


def sort_by_blast_radius(findings: List[AuditFinding]) -> List[AuditFinding]:
    """Sort findings by blast_radius in descending order (highest first)."""
    return sorted(
        findings,
        key=lambda f: BLAST_RADIUS_WEIGHTS[f.blast_radius],
        reverse=True,
    )


# ---------------------------------------------------------------------------
# Semantic deduplication helpers
# ---------------------------------------------------------------------------


def _truncate_field(text: str, max_len: int = _MAX_TRACE_LEN) -> str:
    """Truncate a text field, appending ``[truncated]`` if it exceeds *max_len*."""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "\n[truncated]"


def _group_findings(findings: List[AuditFinding]) -> List[List[AuditFinding]]:
    """Partition findings into groups by ``(file_path, category)``.

    Args:
        findings: Raw findings from all specialist agents.

    Returns:
        List of groups, where each group is a list of findings sharing the
        same ``(file_path, category)`` tuple.
    """
    if not findings:
        return []

    groups: dict[tuple[str, str], list[AuditFinding]] = defaultdict(list)
    for finding in findings:
        key = (finding.file_path, finding.category)
        groups[key].append(finding)

    return list(groups.values())


def _serialize_finding(f: AuditFinding) -> dict:
    """Serialize a single finding for the LLM prompt, truncating long fields."""
    data = f.model_dump()
    if data.get("data_flow_trace"):
        data["data_flow_trace"] = _truncate_field(data["data_flow_trace"])
    return data


def _merge_group_via_llm(
    group: List[AuditFinding],
    llm: BaseChatModel,
    usage_handler: Optional[Any] = None,
) -> Optional[List[AuditFinding]]:
    """Send a group of findings to the LLM for semantic merging.

    Args:
        group: Findings sharing the same ``(file_path, category)``.
        llm: Chat model with structured output support.
        usage_handler: Optional callback handler attached to the merge LLM call
            via ``config={"callbacks": [...]}`` to capture token usage. When
            ``None`` (default) no callbacks are attached.

    Returns:
        Merged findings list on success, or ``None`` on any failure
        (exception, validation error, or empty result).
    """
    try:
        structured_llm = llm.with_structured_output(FindingsList)

        findings_json = json.dumps(
            [_serialize_finding(f) for f in group],
            indent=2,
            ensure_ascii=False,
        )

        human_content = MERGE_HUMAN_PROMPT.format(
            file_path=group[0].file_path,
            category=group[0].category,
            findings_json=findings_json,
        )

        messages = [
            ("system", MERGE_SYSTEM_PROMPT),
            ("human", human_content),
        ]

        invoke_kwargs: dict = {}
        if usage_handler is not None:
            invoke_kwargs["config"] = {"callbacks": [usage_handler]}
        result: FindingsList = structured_llm.invoke(messages, **invoke_kwargs)

        if not result.findings:
            logger.warning("LLM returned empty findings for group; triggering fallback")
            return None

        return result.findings

    except Exception:
        logger.exception("LLM merge failed for group; triggering fallback")
        return None


def deduplicate_semantic(
    findings: List[AuditFinding],
    llm: BaseChatModel,
    usage_handler: Optional[Any] = None,
) -> List[AuditFinding]:
    """Semantic deduplication: group → singleton pass-through → LLM merge → fallback.

    For each group of findings sharing ``(file_path, category)``:
    - Singleton groups (1 finding) pass through without LLM invocation.
    - Multi-finding groups are sent to the LLM for semantic merging.
    - If the LLM fails or returns empty, fall back to deterministic ``deduplicate()``.

    Args:
        findings: Raw findings from all specialist agents.
        llm: Chat model with structured output support.
        usage_handler: Optional callback handler forwarded to each LLM merge
            call to capture token usage. When ``None`` (default) no callbacks
            are attached.

    Returns:
        Deduplicated and merged findings list.
    """
    if not findings:
        return []

    groups = _group_findings(findings)
    result: list[AuditFinding] = []

    for group in groups:
        if len(group) == 1:
            # Singleton: pass through without LLM call.
            result.extend(group)
        else:
            # Multi-finding: attempt LLM merge.
            merged = _merge_group_via_llm(group, llm, usage_handler=usage_handler)
            if merged is not None and len(merged) > 0:
                result.extend(merged)
            else:
                # Fallback to deterministic dedup for this group.
                result.extend(deduplicate(group))

    return result


def generate_report(
    findings: List[AuditFinding],
    *,
    llm: Optional[BaseChatModel] = None,
    degraded: bool = False,
    degraded_reason: Optional[str] = None,
    usage_handler: Optional[Any] = None,
    sast_summary: Optional[Dict[str, int]] = None,
) -> str:
    """Generate a Markdown security audit report from raw findings.

    The report:
    1. Deduplicates findings (semantic if *llm* provided, deterministic otherwise).
    2. Sorts by blast_radius descending.
    3. Formats each finding with data flow trace, PoC, and remediation.
    4. Appends a degradation notice when ``degraded`` is True.

    Args:
        findings: Raw findings from all specialist agents.
        llm: Optional chat model for semantic deduplication. When ``None``,
            the original deterministic ``deduplicate()`` is used (backward compat).
        degraded: When True, appends a degradation notice to the report.
        degraded_reason: Optional reason for degradation (included in notice).
        usage_handler: Optional callback handler forwarded to the semantic
            dedup LLM merge calls to capture token usage. When ``None``
            (default) no callbacks are attached.
        sast_summary: Optional SAST evaluation counts dict with keys
            ``evaluated``, ``confirmed``, ``false_positives``, ``intentional``.
            When provided, a summary line is rendered in the report header.

    Returns:
        Markdown-formatted audit report string.
    """
    raw_count = len(findings)

    if llm is not None:
        deduped = deduplicate_semantic(findings, llm, usage_handler=usage_handler)
    else:
        deduped = deduplicate(findings)

    sorted_findings = sort_by_blast_radius(deduped)

    if not sorted_findings:
        report = "# Security Audit Report\n\nNo vulnerabilities found.\n"
        if sast_summary:
            s = sast_summary
            report += (
                f"**SAST evaluation**: {s['evaluated']} findings evaluated → "
                f"{s['confirmed']} confirmed, "
                f"{s['false_positives']} false positives, "
                f"{s['intentional']} intentional\n"
            )
        if degraded:
            report += _degradation_footer(degraded_reason)
        return report

    lines: list[str] = []
    lines.append("# Security Audit Report\n")

    if raw_count != len(deduped):
        lines.append(
            f"**Total findings**: {len(deduped)} "
            f"(after deduplication from {raw_count} raw)\n"
        )
    else:
        lines.append(f"**Total findings**: {len(deduped)}\n")

    # SAST evaluation summary line (when raw SAST findings were evaluated)
    if sast_summary:
        s = sast_summary
        lines.append(
            f"**SAST evaluation**: {s['evaluated']} findings evaluated → "
            f"{s['confirmed']} confirmed, "
            f"{s['false_positives']} false positives, "
            f"{s['intentional']} intentional\n"
        )

    lines.append("---\n")

    for i, finding in enumerate(sorted_findings, 1):
        origin_badge = f" `[{finding.origin}]`" if finding.origin else ""
        lines.append(f"## {i}. {finding.issue_title} ({finding.category}){origin_badge}\n")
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

    report = "\n".join(lines)

    if degraded:
        report += _degradation_footer(degraded_reason)

    return report


# ---------------------------------------------------------------------------
# Degradation notice
# ---------------------------------------------------------------------------

_DEGRADATION_NOTICE = (
    "análisis degradado: la vectorización del código falló, "
    "se usó análisis estándar"
)


def _degradation_footer(reason: Optional[str] = None) -> str:
    """Build a Markdown degradation notice footer.

    Args:
        reason: Optional reason for degradation.

    Returns:
        Markdown footer string with the degradation notice.
    """
    lines = ["\n---\n", f"\n> **⚠️ {_DEGRADATION_NOTICE}**\n"]
    if reason:
        lines.append(f"> Reason: {reason}\n")
    return "\n".join(lines)
