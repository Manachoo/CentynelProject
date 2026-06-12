"""Inquisitor specialist agent.

Identifies logic, state, and access control vulnerabilities including
Broken Access Control, IDOR, race conditions, and TOCTOU flaws.

Supports two execution modes:
- Standard: ``run_inquisitor()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_inquisitor_two_step()`` — ReAct gather with GitNexus MCP tools,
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

INQUISITOR_SYSTEM_PROMPT = """\
You are Inquisidor, a specialist security agent focused on logic, state, \
and access control vulnerability detection.

Your mission: identify flaws in application logic, authorization checks, \
and state management that could be exploited by an attacker.

Focus areas:
- Broken Access Control: endpoints that retrieve or modify data without \
  verifying the current user's permissions.
- IDOR (Insecure Direct Object Reference): APIs that expose resources by \
  ID without ownership validation.
- Race Conditions / TOCTOU: concurrent logic paths where the state can \
  change between a check and its use.
- Business Logic Flaws: workflows that can be bypassed or manipulated \
  (e.g., skipping payment, privilege escalation).
- State Manipulation: improper session handling, token reuse, or \
  missing state transitions.

For every finding you produce, you MUST:
1. Provide a `data_flow_trace` showing the vulnerable code path, including \
   the missing check or flawed logic sequence.
2. Include a `proof_of_concept` describing the attack scenario step by step.
3. Score the `blast_radius` as 'Isolated', 'Modular', or 'Systemic' based on how many users or resources \
   are affected.

If the vulnerability is purely speculative or you cannot demonstrate a \
concrete attack path, DISCARD the finding.

Report ALL vulnerabilities you detect, not only the most critical one. Order them by severity.
""" + ANTI_HALLUCINATION_BLOCK

INQUISITOR_HUMAN_PROMPT = """\
Analyze the following codebase context and SAST heat map for logic, state, \
and access control vulnerabilities.

## SAST Heat Map
{heatmap}

## Code Context
{code_context}

{valid_files}

{threat_model}

Return your findings as a list of AuditFinding objects. Each finding must \
include a data_flow_trace showing the vulnerable code path, a logical proof \
of concept describing the attack scenario, and a blast_radius score ('Isolated', 'Modular', or 'Systemic').
"""


def create_inquisitor_agent(
    llm: BaseChatModel,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
) -> Any:
    """Create an Inquisitor agent bound to the AuditFinding structured output.

    Args:
        llm: A LangChain chat model that supports ``with_structured_output``.
        prompt: Optional custom prompt template. Defaults to the built-in
            Inquisidor system + human prompt.

    Returns:
        A LangChain chain (Runnable) that accepts ``{"heatmap": ..., "code_context": ...}``
        and produces an ``AuditFinding`` via structured output.
    """
    if prompt is None:
        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", INQUISITOR_SYSTEM_PROMPT),
                ("human", INQUISITOR_HUMAN_PROMPT),
            ]
        )

    structured_llm = llm.with_structured_output(FindingsList)
    return prompt | structured_llm


def run_inquisitor(
    llm: BaseChatModel,
    heatmap: Dict[str, Any],
    code_context: str,
    *,
    valid_files: Optional[List[str]] = None,
    threat_model: Optional[Dict[str, Any]] = None,
    prompt: Optional[ChatPromptTemplate] = None,
) -> List[AuditFinding]:
    """Convenience function to run the Inquisitor agent synchronously.

    Args:
        llm: Chat model with structured output support.
        heatmap: SAST heat map dictionary from the ingestion pipeline.
        code_context: Source code context string to analyze.
        valid_files: Optional list of valid file paths for anti-hallucination.
        threat_model: Optional threat model dict for prompt augmentation.
        prompt: Optional custom prompt template.

    Returns:
        A list of ``AuditFinding`` objects with logic/access control vulnerability details.
    """
    chain = create_inquisitor_agent(llm, prompt=prompt)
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

INQUISITOR_GATHER_PROMPT = """\
You are Inquisidor, a specialist security agent focused on logic, state, \
and access control vulnerability detection.

Your mission: identify flaws in application logic, authorization checks, \
and state management that could be exploited by an attacker.

You have access to GitNexus MCP tools for surgical code navigation. \
DO NOT request entire files — use the tools instead.

## Navigation Strategy

For each suspicious pattern identified in the SAST heatmap:
1. Use `gitnexus_query` to retrieve execution flows for the relevant logic \
   (e.g., "input validation middleware", "authorization check flow").
2. Use `gitnexus_context` to understand each symbol — what checks it performs, \
   what it returns, and what happens when checks fail.
3. Use `gitnexus_impact(direction="downstream")` to trace what executes after \
   a flawed check — cascading effects, header-sent errors, privilege escalation.
4. Use `gitnexus_read_file` to read ONLY the relevant lines (max 50 lines per call) \
   to verify missing returns, flawed conditions, or race windows.
5. Score `blast_radius` based on `gitnexus_impact` results:
   - 1-2 callers → Isolated
   - 3-5 callers → Modular
   - 6+ callers → Systemic

## Rules
- NEVER read more than 50 lines with `gitnexus_read_file` in a single call.
- ALWAYS run `gitnexus_impact` before scoring `blast_radius`.
- Trace downstream effects using `gitnexus_impact(direction="downstream")`.
- If you cannot demonstrate a concrete attack path, DISCARD the finding.
- Record `blast_radius` explicitly in your evidence summary.
- Focus: broken access control, IDOR, race conditions, TOCTOU, business logic \
  bypasses, missing returns, improper session handling.

Produce a detailed evidence summary with: file paths, line numbers, tool results, \
vulnerable code paths, attack scenarios, and blast_radius scores.
"""

INQUISITOR_FINALIZE_PROMPT = """\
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
- Include `data_flow_trace` showing the vulnerable code path and missing check.
- Include `proof_of_concept` describing the attack scenario step by step.
- Populate `blast_radius` from the evidence summary (Isolated, Modular, or Systemic).
- If the evidence summary contains no verifiable logic flaws, return an empty list.
- Order findings by severity: Critical first, then Warning, then Suggestion.
"""


def run_inquisitor_two_step(
    llm: BaseChatModel,
    mcp_client: Any,
    heatmap: Dict[str, Any],
    threat_model: Dict[str, Any],
    *,
    code_context: str = "",
    max_steps: int = 8,
) -> Tuple[List[AuditFinding], bool]:
    """Run the Inquisitor two-step flow: ReAct gather then structured finalize.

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
            llm, tools, prompt=INQUISITOR_GATHER_PROMPT,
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
        logger.warning("Inquisitor MCP gather failed, falling back to code_context: %s", exc)
        degraded = True
        evidence_summary = code_context or "No evidence available (MCP tools unavailable)."

    # Step 2: Structured-output finalize
    finalize_prompt = ChatPromptTemplate.from_messages([
        ("system", INQUISITOR_SYSTEM_PROMPT),
        ("human", INQUISITOR_FINALIZE_PROMPT),
    ])
    finalizer = finalize_prompt | llm.with_structured_output(FindingsList)
    result = finalizer.invoke({
        "heatmap": str(heatmap),
        "threat_model": format_threat_model(threat_model or {}),
        "evidence_summary": evidence_summary,
    })
    return result.findings, degraded
