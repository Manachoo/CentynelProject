"""Threat modeling pre-analysis agent.

Identifies high-level attack surfaces, technology risks, structural weaknesses,
and recommended focus areas before specialist agents run. Provides architectural
context to improve specialist finding relevance. Internal-only — not exposed
in the final synthesizer report.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from langchain_core.language_models import BaseChatModel
from langchain_core.prompts import ChatPromptTemplate

from ia_forense.agents.diagnostics import (
    DiagnosticsCollector,
    build_error_diagnostic,
    build_input_state,
    build_specialist_diagnostic,
)
from ia_forense.models.schema import ThreatModel

logger = logging.getLogger(__name__)

_THREAT_AGENT = "threat_modeling"

THREAT_MODELING_SYSTEM_PROMPT = """\
You are a threat modeling analyst. Your role is to perform a HIGH-LEVEL \
structural analysis of the codebase to identify attack surfaces, technology \
risks, and architectural weaknesses.

IMPORTANT CONSTRAINTS:
- Do NOT perform per-file or per-line analysis.
- Do NOT report specific vulnerabilities or findings — that is the specialists' job.
- Focus on CATEGORICAL identification: authentication, API endpoints, database \
  layer, configuration, file handling, etc.
- Identify 5-7 high-level attack surfaces at most.
- Consider the technology stack and its inherent risks.
- Note architectural patterns that increase risk (e.g., monolith, shared state, \
  missing auth layers).

Your output guides specialist agents (Guardian, Hunter, Inquisitor) on where \
to focus their deep analysis.
"""

THREAT_MODELING_HUMAN_PROMPT = """\
Analyze the following codebase context and SAST heat map to produce a high-level \
threat model.

## SAST Heat Map
{heatmap}

## Code Context
{code_context}

Identify:
1. Top 5-7 attack surfaces (categorical, not file-specific)
2. Technology stack risks
3. Structural weaknesses in the architecture
4. Recommended focus areas for deep analysis
"""


def create_threat_modeling_agent(
    llm: BaseChatModel,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
) -> Any:
    """Create a threat modeling agent bound to the ThreatModel structured output.

    Args:
        llm: A LangChain chat model that supports ``with_structured_output``.
        prompt: Optional custom prompt template. Defaults to the built-in
            threat modeling system + human prompt.

    Returns:
        A LangChain chain (Runnable) that accepts ``{"heatmap": ..., "code_context": ...}``
        and produces a ``ThreatModel`` via structured output.
    """
    if prompt is None:
        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", THREAT_MODELING_SYSTEM_PROMPT),
                ("human", THREAT_MODELING_HUMAN_PROMPT),
            ]
        )

    structured_llm = llm.with_structured_output(ThreatModel)
    return prompt | structured_llm


def run_threat_modeling(
    llm: BaseChatModel,
    heatmap: Dict[str, Any],
    code_context: str,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
    usage_handler: Optional[Any] = None,
    diagnostics_collector: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run the threat modeling agent and return the result as a dict.

    On failure (LLM error, timeout, parse failure), returns ``{"threat_model": {}}``
    to allow graceful degradation — specialists continue without threat context.

    Args:
        llm: Chat model with structured output support.
        heatmap: SAST heat map dictionary from the ingestion pipeline.
        code_context: Source code context string to analyze.
        prompt: Optional custom prompt template.
        usage_handler: Optional ``UsageMetadataCallbackHandler`` (or any callback
            handler) attached to the LLM call via ``config={"callbacks": [...]}``
            to capture token usage across OpenAI-compatible providers. When
            ``None`` (default) no callbacks are attached and behaviour is
            unchanged.
        diagnostics_collector: Optional ``DiagnosticsCollector`` capturing the
            raw LLM response for observability. Attached BEFORE
            ``usage_handler`` in ``config={"callbacks": [collector,
            usage_handler]}`` so it never replaces usage tracking. When ``None``
            (default) finding production is unchanged.

    Returns:
        Dict with ``threat_model`` key containing the model dump or empty dict,
        plus a ``diagnostics`` key with a one-element record (model + input
        state, no findings — threat modeling is a pre-analysis step).
    """
    instrumented = diagnostics_collector is not None
    input_state = build_input_state({"heatmap": heatmap, "code_context": code_context}) if instrumented else {}
    try:
        chain = create_threat_modeling_agent(llm, prompt=prompt)
        # Collector precedes usage_handler (never replaces it). Empty list → no
        # ``config`` passed, preserving the un-instrumented call signature.
        callbacks = [c for c in (diagnostics_collector, usage_handler) if c is not None]
        invoke_kwargs: Dict[str, Any] = {}
        if callbacks:
            invoke_kwargs["config"] = {"callbacks": callbacks}
        result: ThreatModel = chain.invoke(
            {
                "heatmap": str(heatmap),
                "code_context": code_context,
            },
            **invoke_kwargs,
        )
        out: Dict[str, Any] = {"threat_model": result.model_dump()}
        if instrumented:
            out["diagnostics"] = [build_specialist_diagnostic(
                agent=_THREAT_AGENT, llm=llm, collector=diagnostics_collector,
                findings=[], valid_files=[], input_state=input_state,
            )]
        return out
    except Exception as exc:
        logger.exception("Threat modeling agent failed, returning empty dict")
        out = {"threat_model": {}}
        if instrumented:
            out["diagnostics"] = [build_error_diagnostic(
                agent=_THREAT_AGENT, llm=llm, collector=diagnostics_collector,
                input_state=input_state, exc=exc,
            )]
        return out


def format_threat_model(tm: Dict[str, Any]) -> str:
    """Render a threat model dict as a formatted bullet list for prompt injection.

    Returns an empty string for empty or missing threat model data, so the
    placeholder renders cleanly.

    Args:
        tm: Threat model dictionary (from ``ThreatModel.model_dump()``).

    Returns:
        Formatted string with ``## Threat Model Context`` header and bullet points,
        or empty string if ``tm`` is empty/None.
    """
    if not tm:
        return ""

    lines = ["## Threat Model Context"]

    attack_surfaces = tm.get("attack_surfaces", [])
    if attack_surfaces:
        lines.append("\n**Attack Surfaces:**")
        for surface in attack_surfaces:
            lines.append(f"- {surface}")

    technology_risks = tm.get("technology_risks", [])
    if technology_risks:
        lines.append("\n**Technology Risks:**")
        for risk in technology_risks:
            lines.append(f"- {risk}")

    structural_weaknesses = tm.get("structural_weaknesses", [])
    if structural_weaknesses:
        lines.append("\n**Structural Weaknesses:**")
        for weakness in structural_weaknesses:
            lines.append(f"- {weakness}")

    recommended_focus_areas = tm.get("recommended_focus_areas", [])
    if recommended_focus_areas:
        lines.append("\n**Recommended Focus Areas:**")
        for area in recommended_focus_areas:
            lines.append(f"- {area}")

    return "\n".join(lines)
