"""Tests for the SAST summarizer prompt construction.

Verifies that the system prompt contains the required classification keywords
and that the human prompt builder produces a compact markdown table of findings.
"""

from __future__ import annotations

from ia_forense.agents.sast_summarizer.prompt import (
    SAST_SUMMARIZER_SYSTEM_PROMPT,
    build_sast_human_prompt,
)


# ===========================================================================
# System prompt tests
# ===========================================================================

class TestSystemPrompt:
    """Verify the SAST summarizer system prompt contains required keywords."""

    def test_prompt_contains_confirmed_keyword(self):
        """The system prompt must mention CONFIRMED."""
        assert "CONFIRMED" in SAST_SUMMARIZER_SYSTEM_PROMPT

    def test_prompt_contains_false_positive_keyword(self):
        """The system prompt must mention FALSE_POSITIVE."""
        assert "FALSE_POSITIVE" in SAST_SUMMARIZER_SYSTEM_PROMPT

    def test_prompt_contains_intentional_keyword(self):
        """The system prompt must mention INTENTIONAL."""
        assert "INTENTIONAL" in SAST_SUMMARIZER_SYSTEM_PROMPT

    def test_prompt_mentions_audit_finding(self):
        """The system prompt must reference AuditFinding."""
        assert "AuditFinding" in SAST_SUMMARIZER_SYSTEM_PROMPT


# ===========================================================================
# Human prompt builder tests
# ===========================================================================

class TestBuildSastHumanPrompt:
    """Verify build_sast_human_prompt produces a compact markdown table."""

    def test_table_header_present(self):
        """The human prompt contains the markdown table header row."""
        findings = [
            {
                "origin": "semgrep",
                "path": "src/app.py",
                "start": {"line": 42},
                "end": {"line": 43},
                "check_id": "python.lang.security.audit.eval",
                "extra": {"severity": "ERROR", "message": "eval(user_input)"},
            }
        ]
        prompt = build_sast_human_prompt(findings, code_context="", valid_files=[])
        assert "| # | origin | file:line |" in prompt
        assert "|---|--------|-----------|" in prompt

    def test_finding_index_in_table(self):
        """The table row includes the finding index (0-based)."""
        findings = [
            {
                "origin": "semgrep",
                "path": "src/app.py",
                "start": {"line": 42},
                "end": {"line": 43},
                "check_id": "python.lang.security.audit.eval",
                "extra": {"severity": "ERROR", "message": "eval(user_input)"},
            }
        ]
        prompt = build_sast_human_prompt(findings, code_context="", valid_files=[])
        assert "| 0 | semgrep |" in prompt

    def test_code_context_included(self):
        """The human prompt includes the code context block."""
        findings = []
        prompt = build_sast_human_prompt(findings, code_context="```python\ndef foo(): pass\n```", valid_files=[])
        assert "def foo" in prompt

    def test_code_context_empty_omitted(self):
        """When code_context is empty, the prompt still renders (no crash)."""
        prompt = build_sast_human_prompt([], code_context="", valid_files=[])
        assert isinstance(prompt, str)
        assert len(prompt) > 0

    def test_valid_files_included(self):
        """The human prompt includes the valid file inventory."""
        prompt = build_sast_human_prompt([], code_context="", valid_files=["src/app.py", "src/api.py"])
        assert "src/app.py" in prompt
        assert "src/api.py" in prompt

    def test_multiple_findings_produce_multiple_rows(self):
        """Multiple findings produce multiple table rows."""
        findings = [
            {
                "origin": "semgrep",
                "path": "src/a.py",
                "start": {"line": 10}, "end": {"line": 11},
                "check_id": "rule-a",
                "extra": {"severity": "ERROR", "message": "issue a"},
            },
            {
                "origin": "gitleaks",
                "path": ".env",
                "start": {"line": 3}, "end": {"line": 3},
                "RuleID": "generic-api-key",
                "extra": {"severity": "HIGH", "message": "API_KEY=..."},
            },
        ]
        prompt = build_sast_human_prompt(findings, code_context="", valid_files=[])
        assert "| 0 | semgrep |" in prompt
        assert "| 1 | gitleaks |" in prompt