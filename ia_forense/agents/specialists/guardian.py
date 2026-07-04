"""Guardian specialist agent.

Identifies trust boundary violations: untrusted input crossing into sensitive
sinks without adequate validation or sanitization.

Supports two execution modes:
- Standard: ``run_guardian()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_guardian_two_step()`` — ReAct gather with Graphify-enhanced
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
    graphify_report: Optional[str] = None,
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
            "graphify_report": graphify_report or "No Graphify report available.",
        }
    )
    return result.findings


