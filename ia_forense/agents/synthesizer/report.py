"""Synthesizer report generator.

Aggregates, deduplicates, and prioritizes findings from all specialist
agents into a final Markdown report sorted by blast radius.

Supports both deterministic dedup (default) and LLM-powered semantic
deduplication that merges findings sharing the same root cause.
"""

from __future__ import annotations

import json
import logging
import os
from collections import defaultdict
from typing import Any, Dict, List, Optional

from langchain_core.language_models import BaseChatModel

from ia_forense.models.schema import AuditFinding, FindingsList

logger = logging.getLogger(__name__)

# Shared weight mapping used by deduplicate, sort_by_blast_radius, and semantic dedup.
BLAST_RADIUS_WEIGHTS: dict[str, int] = {"Systemic": 3, "Modular": 2, "Isolated": 1}

# Severity ordering used to pick the "survivor" source finding in semantic merge (D7).
_SEVERITY_WEIGHTS: dict[str, int] = {"Critical": 3, "Warning": 2, "Suggestion": 1}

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

1. **Structured Markdown Evidence with Perspective Attribution**: The merged \
`evidence` field MUST use structured Markdown with a \
`### Perspective: {{source_agent}}` header for each source finding, where \
`{{source_agent}}` is that source finding's `agent` field (use `unknown` when \
`agent` is null). Never concatenate evidence as plain text and never drop a \
source finding's perspective header.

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
    """Serialize a single finding for the LLM merge prompt, truncating long fields.

    Always surfaces ``agent`` and ``origin`` so the semantic-merge prompt can
    render `### Perspective: {{source_agent}}` headers (see
    ``MERGE_SYSTEM_PROMPT`` rule #1). A ``None`` agent is rendered as
    ``"unknown"`` so legacy/untagged findings still get a labeled perspective
    rather than a null label the LLM might drop.
    """
    data = f.model_dump()
    if data.get("data_flow_trace"):
        data["data_flow_trace"] = _truncate_field(data["data_flow_trace"])
    # Guarantee a non-null perspective label for the merge prompt.
    data["agent"] = f.agent or "unknown"
    return data


def _with_merge_attribution(
    merged: List[AuditFinding],
    sources: List[AuditFinding],
) -> List[AuditFinding]:
    """Attach ``agent``/``co_agents`` attribution to LLM-merged findings (design D7).

    Each merged finding's ``agent`` is set to the *survivor* source finding's
    agent — the source with the highest severity, tie-broken by blast radius
    (the same "most critical source" the merge rules privilege for the line
    range). When the group spanned more than one distinct specialist
    (``>1`` non-null ``agent`` among *sources*), ``co_agents`` is populated
    with the *other* distinct agents so the UI can render "merged across
    guardian, hunter". ``model_copy`` is used so the LLM-returned findings are
    not mutated.

    Args:
        merged: Findings returned by the LLM merge.
        sources: The original group of source findings that were merged.

    Returns:
        A new list of findings with attribution applied. When the group had
        zero or one distinct agent, only the primary ``agent`` is (re)set and
        ``co_agents`` is left ``None`` (the pre-attribution behavior).
    """
    if not sources or not merged:
        return merged

    distinct_agents = sorted({f.agent for f in sources if f.agent})

    # Survivor = most critical source finding (severity, then blast radius).
    survivor = max(
        sources,
        key=lambda f: (
            _SEVERITY_WEIGHTS.get(f.severity, 0),
            BLAST_RADIUS_WEIGHTS.get(f.blast_radius, 0),
        ),
    )
    survivor_agent = survivor.agent

    if len(distinct_agents) < 2:
        # Single (or no) agent contributed — preserve the survivor's identity
        # without a co_agents list. Nothing to do if the survivor was untagged.
        if survivor_agent is None:
            return merged
        return [f.model_copy(update={"agent": survivor_agent}) for f in merged]

    # Cross-agent merge: record the other distinct agents on every merged finding.
    others = [a for a in distinct_agents if a != survivor_agent]
    update: Dict[str, Any] = {"co_agents": others}
    if survivor_agent is not None:
        update["agent"] = survivor_agent
    return [f.model_copy(update=update) for f in merged]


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

        # Attribution: stamp merged findings with the survivor's ``agent`` and,
        # when the group spanned >1 specialist, the contributing ``co_agents``
        # (design D7). Transparent when the sources were untagged (legacy).
        return _with_merge_attribution(result.findings, group)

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


# ---------------------------------------------------------------------------
# Dedup mode resolution (IA_FORENSE_DEDUP_MODE) and single-source dedupe entry
# ---------------------------------------------------------------------------

_DEDUP_MODE_AUTO = "auto"
_DEDUP_MODE_SEMANTIC = "semantic"
_DEDUP_MODE_DETERMINISTIC = "deterministic"
_VALID_DEDUP_MODES = frozenset(
    {_DEDUP_MODE_AUTO, _DEDUP_MODE_SEMANTIC, _DEDUP_MODE_DETERMINISTIC}
)


def _resolve_dedup_mode(dedup_mode: str) -> str:
    """Resolve the effective dedup mode, honoring the ``IA_FORENSE_DEDUP_MODE`` env.

    *dedup_mode* is the caller-supplied hint. When it is ``"auto"`` (the
    default), the ``IA_FORENSE_DEDUP_MODE`` environment variable is consulted:
    a valid value (``auto|semantic|deterministic``) overrides the hint, while
    an unset or invalid value leaves the mode as ``"auto"``. An explicit,
    non-``auto`` *dedup_mode* always wins over the environment variable.

    Args:
        dedup_mode: Caller-supplied mode hint (``"auto"`` by default).

    Returns:
        One of ``"auto"``, ``"semantic"``, or ``"deterministic"``.
    """
    mode = (dedup_mode or _DEDUP_MODE_AUTO).strip().lower()
    if mode not in _VALID_DEDUP_MODES:
        logger.warning(
            "Invalid dedup_mode=%r; falling back to %r",
            dedup_mode,
            _DEDUP_MODE_AUTO,
        )
        mode = _DEDUP_MODE_AUTO

    if mode == _DEDUP_MODE_AUTO:
        env_raw = os.environ.get("IA_FORENSE_DEDUP_MODE", _DEDUP_MODE_AUTO)
        env_norm = env_raw.strip().lower()
        if env_norm in _VALID_DEDUP_MODES and env_norm != _DEDUP_MODE_AUTO:
            mode = env_norm
        elif env_norm and env_norm not in _VALID_DEDUP_MODES:
            logger.warning(
                "Invalid IA_FORENSE_DEDUP_MODE=%r; falling back to %r",
                env_raw,
                _DEDUP_MODE_AUTO,
            )
    return mode


def dedupe_findings(
    findings: List[AuditFinding],
    *,
    llm: Optional[BaseChatModel] = None,
    usage_handler: Optional[Any] = None,
    dedup_mode: str = _DEDUP_MODE_AUTO,
) -> List[AuditFinding]:
    """Single source of truth for finding deduplication.

    Honors the ``IA_FORENSE_DEDUP_MODE`` environment variable
    (``auto|semantic|deterministic``) when *dedup_mode* is ``"auto"`` (the
    default). Effective resolution:

    - ``auto`` (default / unset) → ``semantic`` when *llm* is supplied,
      otherwise ``deterministic``.
    - ``semantic`` → semantic dedup via :func:`deduplicate_semantic`; falls
      back to :func:`deduplicate` when *llm* is ``None`` (semantic dedup
      requires an LLM).
    - ``deterministic`` → :func:`deduplicate` regardless of *llm* (the LLM is
      ignored, mirroring the legacy pre-semantic behavior).

    This function never mutates *findings*; it returns a new post-dedup list.

    Args:
        findings: Raw findings from all specialist agents (post-validation).
        llm: Optional chat model for semantic deduplication.
        usage_handler: Optional callback handler forwarded to semantic merge
            LLM calls to capture token usage. When ``None`` (default) no
            callbacks are attached.
        dedup_mode: Mode hint (``"auto"`` by default); see resolution rules.

    Returns:
        The deduplicated findings list.
    """
    if not findings:
        return []

    mode = _resolve_dedup_mode(dedup_mode)

    if mode == _DEDUP_MODE_AUTO:
        mode = _DEDUP_MODE_SEMANTIC if llm is not None else _DEDUP_MODE_DETERMINISTIC

    if mode == _DEDUP_MODE_SEMANTIC:
        if llm is None:
            # ``semantic`` requested but no LLM available → deterministic.
            return deduplicate(findings)
        return deduplicate_semantic(findings, llm, usage_handler=usage_handler)

    return deduplicate(findings)


def generate_report(
    findings: List[AuditFinding],
    *,
    llm: Optional[BaseChatModel] = None,
    degraded: bool = False,
    degraded_reason: Optional[str] = None,
    usage_handler: Optional[Any] = None,
    sast_summary: Optional[Dict[str, int]] = None,
    dedup: bool = True,
) -> str:
    """Generate a Markdown security audit report from findings.

    The report:
    1. Deduplicates findings via the single-source :func:`dedupe_findings`
       (semantic if *llm* is provided or ``IA_FORENSE_DEDUP_MODE=semantic``,
       deterministic otherwise) — unless *dedup* is ``False``, in which case
       the input list is rendered verbatim (used by ``_synthesize_node`` so
       the report count matches the canonical ``final_findings`` exactly;
       REQ-C1).
    2. Sorts by blast_radius descending.
    3. Formats each finding with data flow trace, PoC, and remediation.
    4. Appends a degradation notice when ``degraded`` is True.

    Args:
        findings: Findings to render. When *dedup* is ``True`` (default) these
            are treated as raw findings and deduplicated internally. When
            *dedup* is ``False`` they are treated as the canonical deduped
            list and rendered as-is.
        llm: Optional chat model for semantic deduplication. When ``None``,
            deterministic ``deduplicate()`` is used (backward compat). Ignored
            when *dedup* is ``False``.
        degraded: When True, appends a degradation notice to the report.
        degraded_reason: Optional reason for degradation (included in notice).
        usage_handler: Optional callback handler forwarded to the semantic
            dedup LLM merge calls to capture token usage. When ``None``
            (default) no callbacks are attached. Ignored when *dedup* is
            ``False``.
        sast_summary: Optional SAST evaluation counts dict with keys
            ``evaluated``, ``confirmed``, ``false_positives``, ``intentional``.
            When provided, a summary line is rendered in the report header.
        dedup: When ``True`` (default) findings are deduplicated through
            :func:`dedupe_findings` before rendering. When ``False``, the
            input list is rendered as-is — used by the orchestrator to render
            an already-deduplicated canonical list without a second dedup pass
            (otherwise deterministic re-dedup could collapse legitimately
            distinct findings sharing ``(file_path, category)`` + overlapping
            lines that a prior semantic dedup intentionally kept separate).

    Returns:
        Markdown-formatted audit report string.
    """
    raw_count = len(findings)

    if dedup:
        deduped = dedupe_findings(
            findings,
            llm=llm,
            usage_handler=usage_handler,
        )
    else:
        # Caller has already produced the canonical deduped list; render it
        # verbatim so the report count cannot diverge from the canonical
        # ``final_findings`` (REQ-C1). ``llm``/``usage_handler`` are ignored
        # here to avoid a redundant LLM merge pass.
        deduped = list(findings)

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
