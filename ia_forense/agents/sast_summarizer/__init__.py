"""SAST Summarizer agent.

Evaluates raw SAST findings (Semgrep, Gitleaks, Trivy) via a single batch LLM
call, classifies each as CONFIRMED / FALSE_POSITIVE / INTENTIONAL, and converts
confirmed findings into ``AuditFinding`` objects with ``origin`` set.
"""

from ia_forense.agents.sast_summarizer.runner import run_sast_summarizer

__all__ = ["run_sast_summarizer"]