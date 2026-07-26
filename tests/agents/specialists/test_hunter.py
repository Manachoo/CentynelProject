"""Tests for the Hunter (Cazador) specialist agent.

Tests cover:
- ``run_hunter`` instantiates and processes findings with a mocked LLM.
- Edge cases: empty SAST heatmap, empty code context, and missing inputs.
"""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import Runnable

from ia_forense.agents.specialists.hunter import (
    create_hunter_agent,
    run_hunter,
)
from ia_forense.models.schema import AuditFinding, FindingsList


def _make_valid_finding(**overrides) -> AuditFinding:
    """Helper to create a valid AuditFinding for testing."""
    defaults = dict(
        file_path="src/userService.ts",
        start_line=45,
        end_line=67,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection via mass assignment",
        data_flow_trace="1. req.body.role -> 2. userService.create() -> 3. db.query(INSERT)",
        proof_of_concept="Attacker sends role=admin in registration body to escalate privileges",
        evidence="User-controlled 'role' field passed directly to INSERT query without exclusion",
        suggested_fix="Exclude 'role' from the destructured user input before passing to db.query",
    )
    defaults.update(overrides)
    return AuditFinding(**defaults)


class _MockStructuredLLM(Runnable):
    """A mock that implements Runnable so it works with prompt | structured_llm."""

    def __init__(self, return_value: FindingsList):
        self.return_value = return_value
        self.invoke_calls: list = []

    def invoke(self, input, config=None, **kwargs):  # noqa: A002
        self.invoke_calls.append(input)
        return self.return_value


@pytest.fixture
def mock_llm():
    return Mock(spec=BaseChatModel)


def _bind_structured_output(llm_mock: Mock, return_value: FindingsList) -> _MockStructuredLLM:
    structured = _MockStructuredLLM(return_value)
    llm_mock.with_structured_output.return_value = structured
    return structured


@pytest.fixture
def sample_heatmap():
    return {
        "sast_findings": [
            {"file": "src/userService.ts", "line": 45, "rule": "sql-injection", "confidence": "high"}
        ],
        "hotspots": ["src/userService.ts", "src/controllers/authController.ts"],
        "status": "completed",
    }


@pytest.fixture
def sample_threat_model():
    return {
        "attack_surfaces": ["User registration API", "Database layer"],
        "technology_risks": ["Raw SQL queries"],
        "structural_weaknesses": ["No input validation layer"],
        "recommended_focus_areas": ["Data flow from user input to database queries"],
    }


# ---------------------------------------------------------------------------
# Instantiation / wiring tests
# ---------------------------------------------------------------------------

class TestHunterInstantiation:
    """Verify the Hunter agent can be created with required parameters."""

    def test_create_hunter_agent_returns_runnable(self, mock_llm):
        """create_hunter_agent returns a chain wired to the structured LLM."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        chain = create_hunter_agent(mock_llm)

        assert chain is not None
        mock_llm.with_structured_output.assert_called_once_with(FindingsList)

    def test_create_hunter_agent_accepts_custom_prompt(self, mock_llm):
        """create_hunter_agent accepts a custom prompt template."""
        from langchain_core.prompts import ChatPromptTemplate

        _bind_structured_output(mock_llm, FindingsList(findings=[]))
        custom = ChatPromptTemplate.from_messages(
            [("system", "custom system"), ("human", "{heatmap} {code_context}")]
        )

        chain = create_hunter_agent(mock_llm, prompt=custom)

        assert chain is not None


# ---------------------------------------------------------------------------
# find processing tests
# ---------------------------------------------------------------------------

class TestHunterProcessesFindings:
    """Verify run_hunter returns findings from the mocked LLM."""

    def test_run_hunter_returns_findings_list(
        self, mock_llm, sample_heatmap, sample_threat_model
    ):
        """run_hunter returns the findings emitted by the structured LLM."""
        expected = [_make_valid_finding()]
        _bind_structured_output(mock_llm, FindingsList(findings=expected))

        result = run_hunter(
            mock_llm,
            sample_heatmap,
            "code context string",
            valid_files=["src/userService.ts"],
            threat_model=sample_threat_model,
        )

        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0].category == "Injection"
        # run_hunter tags every emitted finding with its specialist identity (PR2).
        assert result[0].agent == "hunter"
        # Tagging must not disturb other fields emitted by the LLM.
        assert result[0].model_copy(update={"agent": None}) == expected[0]

    def test_run_hunter_invokes_chain_with_prompt_values(
        self, mock_llm, sample_heatmap
    ):
        """run_hunter passes heatmap, code_context, valid_files, and
        threat_model into the chain."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_hunter(
            mock_llm,
            sample_heatmap,
            "ctx",
            valid_files=["src/a.py"],
            threat_model={"attack_surfaces": ["API"]},
        )

        assert len(structured.invoke_calls) == 1
        # The chain renders the prompt template into a ChatPromptValue before
        # invoking the structured LLM, so assert on the rendered content.
        rendered = str(structured.invoke_calls[0])
        assert "ctx" in rendered
        assert "src/a.py" in rendered
        assert "API" in rendered


# ---------------------------------------------------------------------------
# edge cases
# ---------------------------------------------------------------------------

class TestHunterEdgeCases:
    """Verify behaviour on empty/malformed inputs."""

    def test_empty_heatmap_passes_through(self, mock_llm):
        """An empty heatmap still runs the chain and returns any LLM findings."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_hunter(mock_llm, {}, "")

        assert isinstance(result, list)
        assert result == []

    def test_empty_code_context_passes_through(self, mock_llm, sample_heatmap):
        """Empty code context should not crash run_hunter."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_hunter(mock_llm, sample_heatmap, "")

        assert isinstance(result, list)

    def test_empty_findings_result(self, mock_llm, sample_heatmap):
        """When the LLM returns no findings, run_hunter returns an empty list."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_hunter(mock_llm, sample_heatmap, "ctx")

        assert result == []

    def test_none_valid_files_defaults_to_empty(self, mock_llm, sample_heatmap):
        """Passing valid_files=None does not crash (defaults to [])."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_hunter(mock_llm, sample_heatmap, "ctx", valid_files=None)

        assert len(structured.invoke_calls) == 1

    def test_none_threat_model_defaults_to_empty(self, mock_llm, sample_heatmap):
        """Passing threat_model=None does not crash (defaults to {})."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_hunter(mock_llm, sample_heatmap, "ctx", threat_model=None)

        assert len(structured.invoke_calls) == 1

    def test_multiple_findings_preserved(self, mock_llm, sample_heatmap):
        """All findings returned by the LLM are preserved in order."""
        findings = [
            _make_valid_finding(issue_title="Issue A"),
            _make_valid_finding(
                issue_title="Issue B",
                start_line=10,
                end_line=20,
            ),
        ]
        _bind_structured_output(mock_llm, FindingsList(findings=findings))

        result = run_hunter(mock_llm, sample_heatmap, "ctx")

        assert len(result) == 2
        assert result[0].issue_title == "Issue A"
        assert result[1].issue_title == "Issue B"