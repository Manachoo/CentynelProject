"""Agent diagnostics observability for the LLM audit pipeline.

Zero-behavior-change observers: capture raw LLM output (before
``with_structured_output`` consumes it), input-state snapshots, per-finding
validation drops, and SAST verdicts — recorded alongside each orchestrator
node WITHOUT altering finding production.

See SDD change ``llm-finding-gap`` (design decision: raw capture via a custom
``BaseCallbackHandler``; additive ``OrchestratorState.diagnostics`` field;
500-char raw preview + 20-drop cap with "+N more" counter).
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pydantic import ValidationError
from langchain_core.callbacks import BaseCallbackHandler
from typing_extensions import TypedDict

from ia_forense.models.schema import AuditFinding

logger = logging.getLogger(__name__)

# Bloat control (design decision #7): keep per-scan JSONB bounded.
RAW_PREVIEW_CAP = 500
VALUE_PREVIEW_CAP = 120
FINDING_PREVIEW_CAP = 120
MAX_DROPS = 20


class InputState(TypedDict, total=False):
    """Snapshot of the inputs presented to an agent's LLM call."""

    code_context_chars: int
    code_context_empty: bool
    heatmap_findings: int
    valid_files: int


class ValidationDrop(TypedDict, total=False):
    """One finding dropped by a Pydantic validator or the file-inventory check."""

    finding_index: int
    validator: str
    field: Optional[str]
    value_preview: str
    finding_preview: str
    agent_source: Optional[str]  # REQ-7: which specialist produced the finding
    file_path: Optional[str]  # REQ-7: for ``_validate_findings`` drops
    issue_title: Optional[str]  # REQ-7


class SASTVerdictRecord(TypedDict, total=False):
    finding_index: int
    verdict: str
    reasoning: str


class AgentDiagnostic(TypedDict, total=False):
    """Per-agent diagnostic record (all fields optional for backward compat)."""

    agent: str
    model: Optional[str]
    provider: Optional[str]
    input_state: Dict[str, Any]
    raw_response_preview: str  # 500-char cap
    raw_response_length: int  # full length (REQ-1)
    parse_error: Optional[str]  # e.g. "empty_response" (REQ-1)
    findings_emitted: int  # before any validation
    findings_validated: int  # after validation
    validation_drops: List[Dict[str, Any]]  # capped at MAX_DROPS
    validation_drops_overflow: int  # "+N more" counter
    sast_verdicts: Optional[List[Dict[str, Any]]]  # sast_summarizer only
    error: Optional[str]  # str(exc)[:200] on agent crash


class DiagnosticsCollector(BaseCallbackHandler):
    """Capture the raw LLM response text BEFORE ``with_structured_output`` consumes it.

    Overrides both ``on_llm_end`` and ``on_chat_model_end`` so the raw output is
    captured regardless of which hook a provider fires — chat models emit
    ``on_chat_model_end``, and ``on_llm_end`` is kept as a robustness fallback.
    The most-recent invocation overwrites the captured value (drop-probe reads
    the latest emission, which is what produced the returned findings).
    """

    def __init__(self) -> None:
        self.raw_response: str = ""
        self.raw_response_length: int = 0
        self.raw_findings: List[Dict[str, Any]] = []
        self.invocations: int = 0

    def on_llm_end(self, response, **kwargs) -> None:  # type: ignore[override]
        self._capture(response)

    def on_chat_model_end(self, response, **kwargs) -> None:  # type: ignore[override]
        self._capture(response)

    def _capture(self, response) -> None:
        try:
            generations = getattr(response, "generations", None)
            if not generations or not generations[0]:
                return
            gen = generations[0][0]
        except Exception:
            return

        message = getattr(gen, "message", None)
        raw_str = getattr(gen, "text", None) or ""
        raw_findings: List[Dict[str, Any]] = []

        # 1. AIMessage.content — json-mode structured output returns a JSON string.
        content = getattr(message, "content", None)
        raw_findings = _extract_findings_from_content(content)

        # 2. Tool-calling structured output stores parsed args on message.tool_calls
        #    / additional_kwargs["tool_calls"] (content is often empty there).
        tool_calls = getattr(message, "tool_calls", None)
        if not tool_calls:
            additional = getattr(message, "additional_kwargs", None) or {}
            tool_calls = additional.get("tool_calls")
        if not raw_findings and tool_calls:
            for tc in tool_calls:
                args = _tool_call_args(tc)
                if isinstance(args, dict):
                    inner = args.get("findings")
                    if isinstance(inner, list):
                        raw_findings = list(inner)
                        break
                if isinstance(args, list):
                    raw_findings = list(args)
                    break
            raw_str = raw_str or _safe_json(tool_calls)

        if not raw_str:
            if content not in (None, ""):
                raw_str = content if isinstance(content, str) else _safe_json(content)
            elif tool_calls:
                raw_str = _safe_json(tool_calls)

        self.raw_response = str(raw_str or "")
        self.raw_response_length = len(self.raw_response)
        self.raw_findings = raw_findings
        self.invocations += 1


def _tool_call_args(tc: Any) -> Optional[Dict[str, Any]]:
    if isinstance(tc, dict):
        return tc.get("args")
    return getattr(tc, "args", None)


def _extract_findings_from_content(content: Any) -> List[Dict[str, Any]]:
    if not content:
        return []
    try:
        data = content if isinstance(content, (dict, list)) else json.loads(content)
    except Exception:
        return []
    if isinstance(data, dict):
        inner = data.get("findings")
        return list(inner) if isinstance(inner, list) else []
    if isinstance(data, list):
        return data
    return []


def _safe_json(value: Any) -> str:
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except Exception:
        return str(value)


def _truncate(value: Any, cap: int) -> str:
    s = value if isinstance(value, str) else _safe_json(value)
    if len(s) <= cap:
        return s
    return s[:cap] + "\u2026"


def _model_name(llm: Any) -> Optional[str]:
    return getattr(llm, "model_name", None) or getattr(llm, "model", None)


def _infer_provider(llm: Any) -> Optional[str]:
    module = type(llm).__module__ or ""
    model = str(_model_name(llm) or "")
    if "anthropic" in module:
        return "anthropic"
    if "langchain_google" in module:
        return "google"
    if "langchain_openai" in module:
        base_url = getattr(llm, "openai_api_base", None) or getattr(llm, "base_url", "") or ""
        if "openrouter" in str(base_url).lower() or "/" in model:
            return "openrouter"
        return "openai"
    return None


def build_input_state(state: Dict[str, Any]) -> Dict[str, Any]:
    """Build the diagnostic input-state snapshot for an agent invocation."""
    code_context = state.get("code_context", "") or ""
    heatmap = state.get("heatmap", {}) or {}
    valid_files = state.get("valid_files", []) or []
    return {
        "code_context_chars": len(code_context),
        "code_context_empty": len(code_context) == 0,
        "heatmap_findings": len(heatmap.get("sast_findings", []) or []),
        "valid_files": len(valid_files),
    }


def drop_probe(raw_findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Re-validate each raw finding individually to surface what the
    all-or-nothing ``FindingsList`` validator would have rejected.

    Pure observation — never feeds back into finding production. Returns
    ``{"drops": [...], "overflow": N}`` where ``drops`` is capped at
    ``MAX_DROPS`` and ``overflow`` counts the remainder for the "+N more" counter.
    """
    drops: List[Dict[str, Any]] = []
    for index, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            drops.append({
                "finding_index": index,
                "validator": "invalid_type",
                "field": None,
                "value_preview": _truncate(item, VALUE_PREVIEW_CAP),
                "finding_preview": "",
            })
            continue
        try:
            AuditFinding.model_validate(item)
        except ValidationError as exc:
            for err in exc.errors():
                drops.append(_translate_drop(index, item, err))
        except Exception as exc:  # defensive: unexpected validator failure
            drops.append({
                "finding_index": index,
                "validator": "validation_error",
                "field": None,
                "value_preview": _truncate(str(exc), VALUE_PREVIEW_CAP),
                "finding_preview": _truncate(item, FINDING_PREVIEW_CAP),
            })
    return _cap(drops)


def _translate_drop(index: int, item: Dict[str, Any], err: Dict[str, Any]) -> Dict[str, Any]:
    loc = err.get("loc") or ()
    field = loc[0] if loc else None
    msg = str(err.get("msg", ""))
    if "Placeholder" in msg or "non-empty string" in msg:
        validator = "_reject_placeholders"
    elif "data_flow_trace is required" in msg:
        validator = "_enforce_data_flow_trace"
    elif field == "category":
        validator = "_normalize_category"
    elif field == "data_flow_trace":
        validator = "_enforce_data_flow_trace"
    else:
        validator = "<unknown>"
    value = item.get(field) if isinstance(field, str) else None
    return {
        "finding_index": index,
        "validator": validator,
        "field": str(field) if field is not None else None,
        "value_preview": _truncate(value, VALUE_PREVIEW_CAP),
        "finding_preview": _truncate(item, FINDING_PREVIEW_CAP),
    }


def _cap(drops: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(drops) <= MAX_DROPS:
        return {"drops": drops, "overflow": 0}
    return {"drops": drops[:MAX_DROPS], "overflow": len(drops) - MAX_DROPS}


def _normalize_finding_path(file_path: str, repo_path: Optional[str] = None) -> str:
    """Normalize a finding file_path for valid-inventory matching.

    Mirrors :func:`ia_forense.agents.orchestrator.graph._normalize_file_path`
    so that diagnostic drop predictions stay in sync with the real validator.
    """
    if not file_path or not file_path.strip():
        return file_path

    normalized = file_path.strip()
    normalized = normalized.replace("\\", "/")

    while normalized.startswith("./"):
        normalized = normalized[2:]

    if not normalized:
        return file_path

    if repo_path and normalized.startswith("/"):
        repo_normalized = repo_path.replace("\\", "/").rstrip("/")
        prefix = repo_normalized + "/"
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
        elif normalized == repo_normalized:
            normalized = ""

    while "//" in normalized:
        normalized = normalized.replace("//", "/")

    return normalized


def _file_inventory_drops(
    findings: List[Any], valid_files: List[str], agent: str,
    repo_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Pre-check which findings ``_validate_findings`` will drop for path mismatch.

    Records REQ-7 attribution (``agent_source``) WITHOUT dropping — the real
    ``_validate_findings`` still performs the filtering downstream, so finding
    production is unchanged. Same cap semantics as ``drop_probe``.

    Paths are normalized before comparison (whitespace, leading ``./``,
    backslashes, absolute paths) to match the behaviour of
    ``_validate_findings``.
    """
    if not valid_files or not findings:
        return {"drops": [], "overflow": 0}
    valid_set = set(valid_files)
    drops: List[Dict[str, Any]] = []
    for i, finding in enumerate(findings):
        path = getattr(finding, "file_path", None)
        if path is not None:
            normalized = _normalize_finding_path(path, repo_path=repo_path)
            if normalized not in valid_set:
                drops.append({
                    "finding_index": i,
                    "validator": "_validate_findings",
                    "field": "file_path",
                    "value_preview": _truncate(path, VALUE_PREVIEW_CAP),
                    "finding_preview": _truncate(getattr(finding, "issue_title", ""), FINDING_PREVIEW_CAP),
                    "agent_source": agent,
                    "file_path": path,
                    "issue_title": getattr(finding, "issue_title", None),
                })
    return _cap(drops)


def _new_record(
    *, agent: str, llm: Any, collector: DiagnosticsCollector,
    input_state: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "agent": agent,
        "model": _model_name(llm),
        "provider": _infer_provider(llm),
        "input_state": input_state,
        "raw_response_preview": _truncate(collector.raw_response, RAW_PREVIEW_CAP),
        "raw_response_length": collector.raw_response_length,
        "parse_error": "empty_response" if (collector.invocations and not collector.raw_response) else None,
    }


def build_specialist_diagnostic(
    *,
    agent: str,
    llm: Any,
    collector: DiagnosticsCollector,
    findings: List[Any],
    valid_files: List[str],
    input_state: Dict[str, Any],
    sast_verdicts: Optional[List[Dict[str, Any]]] = None,
    repo_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a per-agent diagnostic record for a specialist node."""
    raw_list = collector.raw_findings
    findings_emitted = len(raw_list) if raw_list else len(findings)

    probe = drop_probe(raw_list)
    drops: List[Dict[str, Any]] = list(probe["drops"])
    overflow: int = int(probe["overflow"])

    # REQ-7: file-inventory pre-check records agent attribution without dropping.
    if findings:
        inv = _file_inventory_drops(findings, valid_files, agent, repo_path=repo_path)
        if inv["drops"]:
            drops.extend(inv["drops"])
            overflow += int(inv["overflow"])
            if len(drops) > MAX_DROPS:
                overflow += len(drops) - MAX_DROPS
                drops = drops[:MAX_DROPS]

    record = _new_record(agent=agent, llm=llm, collector=collector, input_state=input_state)
    record.update({
        "findings_emitted": findings_emitted,
        "findings_validated": len(findings),
        "validation_drops": drops,
        "validation_drops_overflow": overflow,
        "error": None,
    })
    if sast_verdicts is not None:
        record["sast_verdicts"] = sast_verdicts
    return record


def build_error_diagnostic(
    *,
    agent: str,
    llm: Any,
    collector: DiagnosticsCollector,
    input_state: Dict[str, Any],
    exc: BaseException,
) -> Dict[str, Any]:
    """Build a diagnostic record when an agent node crashes.

    Preserves observability on agent crash (a documented 0-finding cause).
    """
    record = _new_record(agent=agent, llm=llm, collector=collector, input_state=input_state)
    record.update({
        "parse_error": None,
        "findings_emitted": len(collector.raw_findings),
        "findings_validated": 0,
        "validation_drops": [],
        "validation_drops_overflow": 0,
        "error": str(exc)[:200],
    })
    return record