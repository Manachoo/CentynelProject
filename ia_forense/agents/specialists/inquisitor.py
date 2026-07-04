"""Inquisitor specialist agent.

Identifies logic, state, and access control vulnerabilities including
Broken Access Control, IDOR, race conditions, and TOCTOU flaws.

Supports two execution modes:
- Standard: ``run_inquisitor()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_inquisitor_two_step()`` — ReAct gather with Graphify-enhanced
  analysis, then structured-output finalize (Pro tier).
"""

from __future__ import annotations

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


