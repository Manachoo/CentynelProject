"""Hunter (Cazador) specialist agent.

Traces data flow from source to sink to identify injection vulnerabilities
(SQL, NoSQL, Shell, LDAP, etc.).

Supports two execution modes:
- Standard: ``run_hunter()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_hunter_two_step()`` — ReAct gather with GitNexus MCP tools,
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

HUNTER_SYSTEM_PROMPT = """\
You are Cazador (Hunter), a specialist security agent focused on data flow \
tracing and injection detection.

Your mission: track data from source (user input, external APIs) to sink \
(database queries, shell commands, file operations) to identify injection \
vulnerabilities.

Focus areas:
- SQL Injection: raw queries built with string concatenation or f-strings.
- NoSQL Injection: MongoDB or similar queries with unsanitized input.
- Command Injection: shell commands constructed from user-controlled data.
- LDAP / XPath / Header injection and other taint-based flaws.

For every finding you produce, you MUST:
1. Provide a complete `data_flow_trace` showing each hop from the source \
   input to the vulnerable sink execution.
2. Include a `proof_of_concept` with a concrete payload that would exploit the \
   injection point.
3. Score the `blast_radius` as 'Isolated', 'Modular', or 'Systemic' based on data exposure or system impact.

ANTI-HALLUCINATION RULE: If you cannot prove a continuous, verifiable trace \
from source to sink within the provided code, DISCARD the finding. Never \
report speculative injection paths.

Report ALL vulnerabilities you detect, not only the most critical one. Order them by severity.
""" + ANTI_HALLUCINATION_BLOCK

HUNTER_HUMAN_PROMPT = """\
Analyze the following codebase context and SAST heat map for injection \
vulnerabilities by tracing data flow from source to sink.

## SAST Heat Map
{heatmap}

## Code Context
{code_context}

{valid_files}

{threat_model}

Return your findings as a list of AuditFinding objects. Each finding must \
include a complete data_flow_trace from the source input to the vulnerable \
sink, a logical proof of concept with a concrete exploit payload, and a \
blast_radius score ('Isolated', 'Modular', or 'Systemic').
"""


def create_hunter_agent(
    llm: BaseChatModel,
    *,
    prompt: Optional[ChatPromptTemplate] = None,
) -> Any:
    """Create a Hunter agent bound to the AuditFinding structured output.

    Args:
        llm: A LangChain chat model that supports ``with_structured_output``.
        prompt: Optional custom prompt template. Defaults to the built-in
            Cazador system + human prompt.

    Returns:
        A LangChain chain (Runnable) that accepts ``{"heatmap": ..., "code_context": ...}``
        and produces an ``AuditFinding`` via structured output.
    """
    if prompt is None:
        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", HUNTER_SYSTEM_PROMPT),
                ("human", HUNTER_HUMAN_PROMPT),
            ]
        )

    structured_llm = llm.with_structured_output(FindingsList)
    return prompt | structured_llm


def run_hunter(
    llm: BaseChatModel,
    heatmap: Dict[str, Any],
    code_context: str,
    *,
    valid_files: Optional[List[str]] = None,
    threat_model: Optional[Dict[str, Any]] = None,
    prompt: Optional[ChatPromptTemplate] = None,
) -> List[AuditFinding]:
    """Convenience function to run the Hunter agent synchronously.

    Args:
        llm: Chat model with structured output support.
        heatmap: SAST heat map dictionary from the ingestion pipeline.
        code_context: Source code context string to analyze.
        valid_files: Optional list of valid file paths for anti-hallucination.
        threat_model: Optional threat model dict for prompt augmentation.
        prompt: Optional custom prompt template.

    Returns:
        A list of ``AuditFinding`` objects with injection vulnerability details.
    """
    chain = create_hunter_agent(llm, prompt=prompt)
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

HUNTER_GATHER_PROMPT = """\
You are Cazador (Hunter), a specialist security agent focused on data flow \
tracing and injection detection.

Your mission: track data from source (user input, external APIs) to sink \
(database queries, shell commands, file operations) to identify injection \
vulnerabilities.

You have access to GitNexus MCP tools for surgical code navigation. \
DO NOT request entire files — use the tools instead.

## Navigation Strategy

For each input point and dangerous sink identified in the SAST heatmap:
1. Use `gitnexus_query` to retrieve execution flows matching the data path \
   (e.g., "user registration flow", "search query flow").
2. Use `gitnexus_context` to understand each symbol in the flow — what data \
   it receives and where it passes it.
3. Use `gitnexus_impact(direction="upstream")` to trace who calls the sink.
4. Use `gitnexus_read_file` to read ONLY the relevant lines (max 50 lines per call) \
   to verify sanitization or its absence.
5. Score `blast_radius` based on `gitnexus_impact` results:
   - 1-2 callers → Isolated
   - 3-5 callers → Modular
   - 6+ callers → Systemic

## Rules
- NEVER read more than 50 lines with `gitnexus_read_file` in a single call.
- ALWAYS run `gitnexus_impact` before scoring `blast_radius`.
- Trace cross-file connections using `gitnexus_query` and `gitnexus_context`.
- If you cannot build a verifiable source-to-sink trace, DISCARD the finding.
- Record `blast_radius` explicitly in your evidence summary.
- Focus: SQL injection, NoSQL injection, command injection, LDAP/XPath/header injection.

Produce a detailed evidence summary with: file paths, line numbers, tool results, \
complete data flow traces from source to sink, and blast_radius scores.
"""

HUNTER_FINALIZE_PROMPT = """\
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
- Include `data_flow_trace` showing each hop from source input to vulnerable sink.
- Include `proof_of_concept` with a concrete exploit payload.
- Populate `blast_radius` from the evidence summary (Isolated, Modular, or Systemic).
- If the evidence summary contains no verifiable injection paths, return an empty list.
- Order findings by severity: Critical first, then Warning, then Suggestion.
"""


def run_hunter_two_step(
    llm: BaseChatModel,
    mcp_client: Any,
    heatmap: Dict[str, Any],
    threat_model: Dict[str, Any],
    *,
    code_context: str = "",
    max_steps: int = 8,
) -> Tuple[List[AuditFinding], bool]:
    """Run the Hunter two-step flow: ReAct gather then structured finalize.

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
            llm, tools, prompt=HUNTER_GATHER_PROMPT,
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
        logger.warning("Hunter MCP gather failed, falling back to code_context: %s", exc)
        degraded = True
        evidence_summary = code_context or "No evidence available (MCP tools unavailable)."

    # Step 2: Structured-output finalize
    finalize_prompt = ChatPromptTemplate.from_messages([
        ("system", HUNTER_SYSTEM_PROMPT),
        ("human", HUNTER_FINALIZE_PROMPT),
    ])
    finalizer = finalize_prompt | llm.with_structured_output(FindingsList)
    result = finalizer.invoke({
        "heatmap": str(heatmap),
        "threat_model": format_threat_model(threat_model or {}),
        "evidence_summary": evidence_summary,
    })
    return result.findings, degraded
