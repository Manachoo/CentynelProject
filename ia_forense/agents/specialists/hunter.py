"""Hunter (Cazador) specialist agent.

Traces data flow from source to sink to identify injection vulnerabilities
(SQL, NoSQL, Shell, LDAP, etc.).

Supports two execution modes:
- Standard: ``run_hunter()`` — uses ``code_context`` string (fallback / free tier).
- Two-step: ``run_hunter_two_step()`` — ReAct gather with Graphify-enhanced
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


