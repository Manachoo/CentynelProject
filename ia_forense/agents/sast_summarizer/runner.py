"""SAST Summarizer runner.

The main entry point is ``run_sast_summarizer`` which:
1. Extracts raw SAST findings from the orchestrator state.
2. Normalizes each finding (multi-key path/line resolution for Semgrep/Gitleaks/Trivy).
3. Filters out malformed findings (logs a warning).
4. Builds a batch prompt and calls the LLM with ``with_structured_output(SASTVerdictList)``.
5. Filters CONFIRMED verdicts, sets ``origin`` on each AuditFinding.
6. Recalculates the summary from actual verdicts (does not trust LLM counts).
7. Returns ``{"findings": [...], "sast_summary": {...}, "diagnostics": [record]}``,
   where the diagnostic record includes the per-verdict ``sast_verdicts``.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from langchain_core.language_models import BaseChatModel

from ia_forense.agents.diagnostics import (
    DiagnosticsCollector,
    build_error_diagnostic,
    build_input_state,
    build_specialist_diagnostic,
)
from ia_forense.agents.sast_summarizer.prompt import (
    SAST_SUMMARIZER_SYSTEM_PROMPT,
    build_sast_human_prompt,
)
from ia_forense.models.schema import SASTVerdictList

logger = logging.getLogger(__name__)

_SAST_AGENT = "sast_summarizer"

# Severity mapping from SAST tools to AuditFinding severity.
_SEVERITY_MAP = {
    # Semgrep
    "ERROR": "Critical",
    "WARNING": "Warning",
    "INFO": "Suggestion",
    # Trivy
    "CRITICAL": "Critical",
    "HIGH": "Warning",
    "MEDIUM": "Suggestion",
    "LOW": "Suggestion",
    # Gitleaks
    "HIGH": "Warning",
    "MEDIUM": "Suggestion",
    "LOW": "Suggestion",
}


def _extract_origin_from_finding(f: Dict[str, Any]) -> Optional[str]:
    """Infer the SAST tool origin from a raw finding dict.

    Args:
        f: A raw SAST finding dict.

    Returns:
        'semgrep', 'gitleaks', 'trivy', or None if undeterminable.
    """
    if "check_id" in f:
        return "semgrep"
    if "RuleID" in f or "Secret" in f:
        return "gitleaks"
    if "Vulnerability" in f or "VulnerabilityID" in f:
        return "trivy"
    return None


def _normalize_sast_finding(f: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Normalize a raw SAST finding dict into a flat structure.

    Handles multi-key path resolution (path/file/File/Target), multi-key line
    resolution (start.line/StartLine/line/Line), and severity extraction from
    Semgrep's ``extra.severity``, Gitleaks' top-level, or Trivy's
    ``Vulnerability.Severity``.

    Args:
        f: A raw SAST finding dict from Semgrep, Gitleaks, or Trivy.

    Returns:
        A normalized dict with keys: file_path, start_line, end_line, rule_id,
        severity, message, and optionally origin. Returns None if the finding
        is missing required fields (path or line number).
    """
    # --- Path resolution ---
    file_path = None
    for key in ("path", "file", "File", "Target"):
        val = f.get(key)
        if isinstance(val, str) and val.strip():
            file_path = val.strip()
            break
    if file_path is None:
        logger.warning("SAST finding missing path/file field — discarding: %s", list(f.keys()))
        return None

    # --- Line number resolution ---
    start_line = None

    # Semgrep style: start.line / start
    start_obj = f.get("start")
    if isinstance(start_obj, dict) and "line" in start_obj:
        start_line = _safe_int(start_obj["line"])
    if start_line is None:
        start_line = _safe_int(f.get("line"))
    if start_line is None:
        start_line = _safe_int(f.get("Line"))
    if start_line is None:
        start_line = _safe_int(f.get("StartLine"))
    if start_line is None:
        # Trivy: no line number (dependency scan), use 1 as default for file-level
        if "Vulnerability" in f:
            start_line = 1
        else:
            logger.warning("SAST finding missing line number — discarding: %s", file_path)
            return None

    # --- End line resolution ---
    end_line = None
    end_obj = f.get("end")
    if isinstance(end_obj, dict) and "line" in end_obj:
        end_line = _safe_int(end_obj["line"])
    if end_line is None:
        end_line = _safe_int(f.get("EndLine"))
    if end_line is None:
        end_line = start_line  # default: same as start

    # --- Rule / check ID ---
    rule_id = (
        f.get("check_id")
        or f.get("RuleID")
        or f.get("rule_id")
        or f.get("Vulnerability", {}).get("VulnerabilityID")
        or f.get("VulnerabilityID")
    )

    # --- Severity ---
    severity = None
    extra = f.get("extra")
    if isinstance(extra, dict):
        severity = extra.get("severity")
    if severity is None:
        vuln = f.get("Vulnerability")
        if isinstance(vuln, dict):
            severity = vuln.get("Severity")
    if severity is None:
        severity = f.get("Severity") or f.get("severity")

    # --- Message / excerpt ---
    message = ""
    if isinstance(extra, dict):
        message = extra.get("message", "") or extra.get("lines", "")
    if not message:
        vuln = f.get("Vulnerability")
        if isinstance(vuln, dict):
            message = vuln.get("Title", "") or vuln.get("Description", "")
            pkg = vuln.get("PkgName")
            if pkg:
                message = f"{pkg}: {message}" if message else pkg
    if not message:
        message = f.get("match", "") or f.get("Secret", "") or ""

    return {
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line,
        "rule_id": rule_id or "unknown",
        "severity": severity,
        "message": message,
        "origin": _extract_origin_from_finding(f),
    }


def _safe_int(val: Any) -> Optional[int]:
    """Safely convert a value to int, returning None on failure."""
    if val is None:
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def run_sast_summarizer(
    state: Dict[str, Any],
    llm: BaseChatModel,
    *,
    usage_handler: Optional[Any] = None,
    diagnostics_collector: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run the SAST summarizer: evaluate raw SAST findings via a batch LLM call.

    Args:
        state: Orchestrator state dict. Must contain ``heatmap`` with
            ``sast_findings`` (a list of raw finding dicts), ``code_context``
            (str), and ``valid_files`` (list[str]).
        llm: Chat model with structured output support.
        usage_handler: Optional callback handler attached to the LLM call via
            ``config={"callbacks": [...]}`` to capture token usage. When
            ``None`` (default) no callbacks are attached.
        diagnostics_collector: Optional ``DiagnosticsCollector`` capturing the
            raw LLM response for observability. Attached BEFORE
            ``usage_handler`` in ``config={"callbacks": [collector,
            usage_handler]}`` so it never replaces usage tracking. When
            ``None`` (default) finding production is unchanged.

    Returns:
        Dict with two keys (``findings``, ``sast_summary``); when a
        ``diagnostics_collector`` is passed a third key ``diagnostics`` is
        added with a one-element diagnostic record (includes ``sast_verdicts``
        on the LLM-evaluated path and an ``error`` on the LLM-failure path).
    """
    heatmap = state.get("heatmap", {})
    raw_findings: List[Dict[str, Any]] = heatmap.get("sast_findings", [])
    # Diagnostics are opt-in: the ``diagnostics`` key is present IFF a collector
    # is passed. Direct callers (and existing tests) get the original shape.
    instrumented = diagnostics_collector is not None
    input_state = build_input_state(state) if instrumented else {}
    collector = diagnostics_collector

    if not raw_findings:
        logger.info("SAST summarizer: no sast_findings - skipping")
        out: Dict[str, Any] = {"findings": [], "sast_summary": None}
        if instrumented:
            out["diagnostics"] = [build_specialist_diagnostic(
                agent=_SAST_AGENT, llm=llm, collector=collector,
                findings=[], valid_files=state.get("valid_files", []),
                input_state=input_state, sast_verdicts=[],
            )]
        return out

    code_context = state.get("code_context", "")
    valid_files = state.get("valid_files", [])

    # 1. Normalize and filter findings
    normalized: List[Dict[str, Any]] = []
    for f in raw_findings:
        n = _normalize_sast_finding(f)
        if n is not None:
            normalized.append(n)

    if not normalized:
        logger.warning("SAST summarizer: all %d findings were malformed - no LLM call", len(raw_findings))
        out = {
            "findings": [],
            "sast_summary": {
                "evaluated": 0,
                "confirmed": 0,
                "false_positives": 0,
                "intentional": 0,
            },
        }
        if instrumented:
            out["diagnostics"] = [build_specialist_diagnostic(
                agent=_SAST_AGENT, llm=llm, collector=collector,
                findings=[], valid_files=valid_files,
                input_state=input_state, sast_verdicts=[],
            )]
        return out

    # 2. Build prompt and call LLM
    human_prompt = build_sast_human_prompt(normalized, code_context, valid_files)
    structured_llm = llm.with_structured_output(SASTVerdictList)
    messages = [("system", SAST_SUMMARIZER_SYSTEM_PROMPT), ("human", human_prompt)]

    # Collector precedes usage_handler (never replaces it). Empty list → no
    # ``config`` passed, preserving the un-instrumented call signature.
    callbacks = [c for c in (diagnostics_collector, usage_handler) if c is not None]
    invoke_kwargs: Dict[str, Any] = {}
    if callbacks:
        invoke_kwargs["config"] = {"callbacks": callbacks}

    try:
        result: SASTVerdictList = structured_llm.invoke(messages, **invoke_kwargs)
    except Exception as exc:
        logger.exception("SAST summarizer: LLM call failed")
        out = {"findings": [], "sast_summary": None}
        if instrumented:
            out["diagnostics"] = [build_error_diagnostic(
                agent=_SAST_AGENT, llm=llm, collector=collector,
                input_state=input_state, exc=exc,
            )]
        return out

    # 3. Filter CONFIRMED verdicts, tag the emitting specialist, and set origin
    confirmed_findings: List = []
    confirmed = 0
    false_positives = 0
    intentional = 0

    for verdict in result.verdicts:
        if verdict.verdict == "CONFIRMED":
            confirmed += 1
            if verdict.audit_finding is not None:
                finding = verdict.audit_finding
                # Tag the emitting specialist and restore SAST tool provenance.
                idx = verdict.finding_index
                update: Dict[str, Any] = {"agent": _SAST_AGENT}
                if 0 <= idx < len(normalized):
                    origin = normalized[idx].get("origin")
                    if origin:
                        update["origin"] = origin
                finding = finding.model_copy(update=update)
                confirmed_findings.append(finding)
        elif verdict.verdict == "FALSE_POSITIVE":
            false_positives += 1
        elif verdict.verdict == "INTENTIONAL":
            intentional += 1

    # Per-verdict diagnostic records (REQ-1: finding_index, verdict, reasoning).
    sast_verdicts = [
        {
            "finding_index": v.finding_index,
            "verdict": v.verdict,
            "reasoning": v.reasoning,
        }
        for v in result.verdicts
    ]

    # 4. Recalculate summary (don't trust LLM counts)
    total_evaluated = len(normalized)
    summary = {
        "evaluated": total_evaluated,
        "confirmed": confirmed,
        "false_positives": false_positives,
        "intentional": intentional,
    }

    logger.info(
        "SAST summarizer: %d evaluated, %d confirmed, %d false positives, %d intentional",
        total_evaluated, confirmed, false_positives, intentional,
    )

    out = {
        "findings": confirmed_findings,
        "sast_summary": summary,
    }
    if instrumented:
        out["diagnostics"] = [build_specialist_diagnostic(
            agent=_SAST_AGENT, llm=llm, collector=collector,
            findings=confirmed_findings, valid_files=valid_files,
            input_state=input_state, sast_verdicts=sast_verdicts,
        )]
    return out