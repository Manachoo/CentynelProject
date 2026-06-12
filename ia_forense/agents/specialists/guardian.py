"""Guardian specialist agent.

Identifies trust boundary violations: untrusted input crossing into sensitive
sinks without adequate validation or sanitization.

Supports two execution modes:
- Standard: ``run_guardian()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_guardian_two_step()`` — ReAct gather with GitNexus MCP tools,
  then structured-output finalize (Pro tier).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from langchain_core.language_models import BaseChatModel
from langchain_core.prompts import ChatPromptTemplate
from langgraph.prebuilt import create_react_agent

from ia_forense.models.schema import AuditFinding, FindingsList
from ia_forense.gitnexus.langchain_tools import get_langchain_tools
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

Return your findings as a list of AuditFinding objects. Each finding must \
include a complete data_flow_trace from the untrusted source to the sensitive \
sink, a proof of concept, and a blast_radius score ('Isolated', 'Modular', or 'Systemic').
"""


def create_guardian_agent(
    llm: BaseChatModel,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
) -> Any:
    """Create a Guardian agent bound to the AuditFinding structured output.

    Args:
        llm: A LangChain chat model that supports ``with_structured_output``.
        prompt: Optional custom prompt template. Defaults to the built-in
            Guardián system + human prompt.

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

    structured_llm = llm.with_structured_output(FindingsList)
    return prompt | structured_llm


def run_guardian(
    llm: BaseChatModel,
    heatmap: Dict[str, Any],
    code_context: str,
    *,
    valid_files: Optional[List[str]] = None,
    threat_model: Optional[Dict[str, Any]] = None,
    prompt: Optional[ChatPromptTemplate] = None,
) -> List[AuditFinding]:
    """Convenience function to run the Guardian agent synchronously.

    Args:
        llm: Chat model with structured output support.
        heatmap: SAST heat map dictionary from the ingestion pipeline.
        code_context: Source code context string to analyze.
        valid_files: Optional list of valid file paths for anti-hallucination.
        threat_model: Optional threat model dict for prompt augmentation.
        prompt: Optional custom prompt template.

    Returns:
        A list of ``AuditFinding`` objects with trust boundary violation details.
    """
    chain = create_guardian_agent(llm, prompt=prompt)
    result = chain.invoke(
        {
            "heatmap": str(heatmap),
            "code_context": code_context,
            "valid_files": format_file_inventory(valid_files or []),
            "threat_model": format_threat_model(threat_model or {}),
        }
    )
    return result.findings


# ---------------------------------------------------------------------------
# Two-step GitNexus flow (Pro tier)
# ---------------------------------------------------------------------------

GUARDIAN_GATHER_PROMPT = """\
You are Guardian, a specialist security agent focused on trust boundary verification.

Your mission: identify instances where untrusted input crosses trust boundaries \
without adequate validation or sanitization.

You have access to GitNexus MCP tools for surgical code navigation. \
DO NOT request entire files — use the tools instead.

## Navigation Strategy

For each finding in the SAST heatmap:
1. Use `gitnexus_context` to understand the symbol at the reported location.
2. Use `gitnexus_impact(direction="upstream")` to trace who calls this code.
3. Use `gitnexus_read_file` to read ONLY the relevant lines (max 50 lines per call).
4. Build a complete `data_flow_trace` from source to sink using multiple tool queries.
5. Score `blast_radius` based on how many callers `gitnexus_impact` returns:
   - 1-2 callers → Isolated
   - 3-5 callers → Modular
   - 6+ callers → Systemic

## Rules
- NEVER read more than 50 lines with `gitnexus_read_file` in a single call.
- ALWAYS run `gitnexus_impact` before scoring `blast_radius`.
- If `gitnexus_context` returns an execution flow, trace ALL steps.
- If you cannot build a verifiable trace, DISCARD the finding.
- Record `blast_radius` explicitly in your evidence summary.
- Focus areas: HTTP params reaching services, file uploads without validation, \
  missing auth middleware, insecure deserialization, credential exposure.

Produce a detailed evidence summary that includes: file paths, line numbers, \
tool results, data flow traces, and blast_radius scores for each finding.
"""

GUARDIAN_FINALIZE_PROMPT = """\
Convert the following evidence summary into a structured list of AuditFinding objects.

## SAST Heat Map
{heatmap}

## Threat Model
{threat_model}

## Evidence Summary
{evidence_summary}

Rules:
- Every finding MUST reference evidence present in the evidence summary above.
- Every file_path and line number must come from the evidence, not from speculation.
- Include `data_flow_trace` for all non-static categories (Injection, Broken Access \
  Control, Race Condition, Trust Boundary). Static categories (Data Leak, \
  Cryptographic Failure) may omit it.
- Populate `blast_radius` from the evidence summary (Isolated, Modular, or Systemic).
- If the evidence summary contains no verifiable findings, return an empty list.
- Order findings by severity: Critical first, then Warning, then Suggestion.
"""


def run_guardian_two_step(
    llm: BaseChatModel,
    mcp_client: Any,
    heatmap: Dict[str, Any],
    threat_model: Dict[str, Any],
    *,
    code_context: str = "",
    max_steps: int = 8,
) -> Tuple[List[AuditFinding], bool]:
    """Run the Guardian two-step flow: ReAct gather then structured finalize.

    Args:
        llm: Chat model with structured output support.
        mcp_client: A started ``GitNexusMCPClient`` instance.
        heatmap: SAST heat map dictionary.
        threat_model: Threat model dictionary.
        code_context: Fallback code context string (used when MCP fails).
        max_steps: Maximum ReAct iterations for the gather step.

    Returns:
        A tuple of (findings, degraded) where degraded is True when the
        MCP path failed and the fallback code_context path was used.
    """
    degraded = False
    evidence_summary = ""

    # Step 1: ReAct gather with MCP tools
    try:
        tools = get_langchain_tools(mcp_client)
        gather_agent = create_react_agent(
            llm, tools, prompt=GUARDIAN_GATHER_PROMPT,
        )
        agent_result = gather_agent.invoke(
            {"messages": [
                ("human", f"## SAST Heat Map\n{heatmap}\n\n"
                          f"## Threat Model\n{format_threat_model(threat_model or {})}")
            ]},
            {"recursion_limit": max_steps},
        )
        evidence_summary = agent_result["messages"][-1].content
    except Exception as exc:
        logger.warning("Guardian MCP gather failed, falling back to code_context: %s", exc)
        degraded = True
        evidence_summary = code_context or "No evidence available (MCP tools unavailable)."

    # Step 2: Structured-output finalize
    finalize_prompt = ChatPromptTemplate.from_messages([
        ("system", GUARDIAN_SYSTEM_PROMPT),
        ("human", GUARDIAN_FINALIZE_PROMPT),
    ])
    finalizer = finalize_prompt | llm.with_structured_output(FindingsList)
    result = finalizer.invoke({
        "heatmap": str(heatmap),
        "threat_model": format_threat_model(threat_model or {}),
        "evidence_summary": evidence_summary,
    })
    return result.findings, degraded
