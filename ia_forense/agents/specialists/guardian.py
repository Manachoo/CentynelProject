"""Guardian specialist agent.

Identifies trust boundary violations: untrusted input crossing into sensitive
sinks without adequate validation or sanitization.

Supports two execution modes:
- Standard: ``run_guardian()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_guardian_two_step()`` — ReAct gather with Graphify-enhanced
  analysis, then structured-output finalize (Pro tier).
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from langchain_core.language_models import BaseChatModel
from langchain_core.prompts import ChatPromptTemplate
from langgraph.prebuilt import create_react_agent

from ia_forense.models.schema import AuditFinding, FindingsList
from ia_forense.agents.prompts.anti_hallucination import (
    ANTI_HALLUCINATION_BLOCK,
    format_file_inventory,
)
from ia_forense.agents.orchestrator.threat_model import format_threat_model

logger = logging.getLogger(__name__)

GUARDIAN_SYSTEM_PROMPT = """\
You are Guardián, a specialist security agent focused on trust boundary verification.

Your mission: identify instances where untrusted input crosses trust boundaries \
without adequate validation or sanitization.

Focus areas:
- HTTP request parameters (query strings, body, headers) reaching internal services.
- File uploads or external API responses used without validation.
- Environment variables or config values injected into sensitive operations.
- Missing input validation before data reaches databases, file systems, or shells.
- Sensitive data exposure: credentials, API keys, or PII logged or leaked.
- Insecure deserialization of untrusted data.

For every finding you produce, you MUST:
1. Provide a verifiable `data_flow_trace` showing the exact path from the \
   untrusted source to the sensitive sink.
2. Include a `proof_of_concept` explaining how an attacker could exploit the gap.
3. Score the `blast_radius` as 'Isolated', 'Modular', or 'Systemic' based on how many downstream components \
   are affected.

If you cannot build a continuous, verifiable data flow trace, DISCARD the \
finding. Exception: findings with category 'Data Leak' or 'Cryptographic Failure' \
are EXEMPT from the data_flow_trace requirement — these are static/configuration \
issues (hardcoded credentials, obsolete algorithms, leaked secrets) that do not \
involve a dynamic source-to-sink path. All other categories (Injection, Broken \
Access Control, Race Condition, Trust Boundary) MUST include a verifiable \
data_flow_trace. Do NOT report speculative or unanchored vulnerabilities.

Report ALL vulnerabilities you detect, not only the most critical one. Order them by severity.
""" + ANTI_HALLUCINATION_BLOCK

GUARDIAN_HUMAN_PROMPT = """\
Analyze the following codebase context and SAST heat map for trust boundary \
violations.

## SAST Heat Map
{heatmap}

## Code Context
{code_context}

{valid_files}

{threat_model}

## Graphify Report
{graphify_report}

Return your findings as a list of AuditFinding objects. Each finding must \
include a complete data_flow_trace from the untrusted source to the sensitive \
sink, a proof of concept, and a blast_radius score ('Isolated', 'Modular', or 'Systemic').
"""


def create_guardian_agent(
    llm: BaseChatModel,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
    use_structured: bool = True,
) -> Any:
    """Create a Guardian agent bound to the AuditFinding structured output.

    Args:
        llm: A LangChain chat model that supports ``with_structured_output``.
        prompt: Optional custom prompt template. Defaults to the built-in
            Guardián system + human prompt.
        use_structured: When ``True`` (default), bind the model with
            ``with_structured_output(FindingsList)``. When ``False``, return a
            raw chain (``prompt | llm``) whose output must be parsed manually
            with :func:`_parse_raw_findings` — used as a fallback for models
            that return HTTP 200 with ``choices: null`` when given a
            ``response_format`` payload.

    Returns:
        A LangChain chain (Runnable) that accepts ``{"heatmap": ..., "code_context": ...}``
        and produces an ``AuditFinding`` via structured output.
    """
    if prompt is None:
        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", GUARDIAN_SYSTEM_PROMPT),
                ("human", GUARDIAN_HUMAN_PROMPT),
            ]
        )

    if use_structured:
        structured_llm = llm.with_structured_output(FindingsList)
        return prompt | structured_llm

    # Fallback for models that don't support structured output: return the raw
    # chain and parse the AIMessage content manually downstream.
    raw_chain = prompt | llm

    def _parse_raw(raw_response) -> FindingsList:
        content = (
            raw_response.content
            if hasattr(raw_response, "content")
            else str(raw_response)
        )
        data = json.loads(content)
        return FindingsList.model_validate(data)

    return raw_chain | _parse_raw


def _tag_agent(findings: List[AuditFinding], agent: str) -> List[AuditFinding]:
    """Return copies of *findings* with the ``agent`` provenance field set.

    Specialists tag their own findings at emit time (design D3) so the
    canonical deduplicated list and every downstream renderer can attribute
    each finding to the specialist that produced it.
    """
    return [f.model_copy(update={"agent": agent}) for f in findings]


def run_guardian(
    llm: BaseChatModel,
    heatmap: Dict[str, Any],
    code_context: str,
    *,
    valid_files: Optional[List[str]] = None,
    threat_model: Optional[Dict[str, Any]] = None,
    graphify_report: Optional[str] = None,
    prompt: Optional[ChatPromptTemplate] = None,
    usage_handler: Optional[Any] = None,
    diagnostics_collector: Optional[Any] = None,
) -> List[AuditFinding]:
    """Convenience function to run the Guardian agent synchronously.

    Args:
        llm: Chat model with structured output support.
        heatmap: SAST heat map dictionary from the ingestion pipeline.
        code_context: Source code context string to analyze.
        valid_files: Optional list of valid file paths for anti-hallucination.
        threat_model: Optional threat model dict for prompt augmentation.
        prompt: Optional custom prompt template.
        usage_handler: Optional ``UsageMetadataCallbackHandler`` (or any callback
            handler) attached to every LLM ``invoke()`` via
            ``config={"callbacks": [...]}`` so token usage is captured for
            OpenAI-compatible providers (OpenRouter included). When ``None``
            (default) no callbacks are attached and behaviour is unchanged.
        diagnostics_collector: Optional ``DiagnosticsCollector`` (or any callback
            handler) capturing the raw LLM response for observability. It is
            attached BEFORE ``usage_handler`` in
            ``config={"callbacks": [collector, usage_handler]}`` so it never
            replaces usage tracking. When ``None`` (default) the finding
            production path is identical to the un-instrumented behaviour.

    Returns:
        A list of ``AuditFinding`` objects with trust boundary violation details.
    """
    chain = create_guardian_agent(llm, prompt=prompt, use_structured=True)
    inputs = {
        "heatmap": str(heatmap),
        "code_context": code_context,
        "valid_files": format_file_inventory(valid_files or []),
        "threat_model": format_threat_model(threat_model or {}),
        "graphify_report": graphify_report or "No Graphify report available.",
    }
    # Collector precedes usage_handler (never replaces it). Empty list → no
    # ``config`` passed, preserving the un-instrumented call signature.
    callbacks = [c for c in (diagnostics_collector, usage_handler) if c is not None]
    invoke_kwargs: Dict[str, Any] = {}
    if callbacks:
        invoke_kwargs["config"] = {"callbacks": callbacks}
    try:
        result = chain.invoke(inputs, **invoke_kwargs)
        return _tag_agent(result.findings, "guardian")
    except (TypeError, Exception) as e:
        # Structured output not supported by this model (e.g. OpenRouter
        # models returning HTTP 200 with choices: null). Retry with manual
        # JSON parsing of the raw AIMessage content.
        logger.warning(
            "Structured output failed (%s), retrying with manual JSON parsing", e
        )
        chain = create_guardian_agent(llm, prompt=prompt, use_structured=False)
        result = chain.invoke(inputs, **invoke_kwargs)
        return _tag_agent(result.findings, "guardian")


