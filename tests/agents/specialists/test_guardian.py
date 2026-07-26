"""Tests for the Guardian specialist agent.

Tests cover:
- ``run_guardian`` instantiates and processes findings with a mocked LLM.
- The ``graphify_report`` optional parameter is accepted (defaults to a
  placeholder string when not supplied).
- Edge cases: empty SAST heatmap, empty code context, and missing LLM output.
"""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import Runnable

from ia_forense.agents.specialists.guardian import (
    create_guardian_agent,
    run_guardian,
)
from ia_forense.models.schema import AuditFinding, FindingsList


def _make_valid_finding(**overrides) -> AuditFinding:
    """Helper to create a valid AuditFinding for testing."""
    defaults = dict(
        file_path="src/server.ts",
        start_line=340,
        end_line=355,
        category="Broken Access Control",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="Unprotected PUT endpoint",
        data_flow_trace="1. PUT /api/Products/:id -> 2. changeProductChallenge() -> 3. db.update()",
        proof_of_concept="Attacker sends PUT request without auth token to modify product",
        evidence="Endpoint lacks authentication middleware, allowing unauthenticated writes",
        suggested_fix="Add requireAuth middleware before the route handler",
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
    """Create a mock LLM whose with_structured_output returns a proper Runnable."""
    llm = Mock(spec=BaseChatModel)
    return llm


def _bind_structured_output(llm_mock: Mock, return_value: FindingsList) -> _MockStructuredLLM:
    """Configure llm.with_structured_output to return a Runnable mock."""
    structured = _MockStructuredLLM(return_value)
    llm_mock.with_structured_output.return_value = structured
    return structured


@pytest.fixture
def sample_heatmap():
    """Sample SAST heatmap for testing."""
    return {
        "sast_findings": [
            {"file": "src/server.ts", "line": 340, "rule": "missing-auth", "confidence": "high"}
        ],
        "hotspots": ["src/server.ts", "src/controllers/"],
        "status": "completed",
    }


@pytest.fixture
def sample_threat_model():
    """Sample threat model for testing."""
    return {
        "attack_surfaces": ["API endpoints", "Authentication"],
        "technology_risks": ["Express.js without helmet"],
        "structural_weaknesses": ["Missing middleware layer"],
        "recommended_focus_areas": ["Authorization checks on write endpoints"],
    }


# ---------------------------------------------------------------------------
# Instantiation / wiring tests
# ---------------------------------------------------------------------------

class TestGuardianInstantiation:
    """Verify the Guardian agent can be created with required parameters."""

    def test_create_guardian_agent_returns_runnable(self, mock_llm):
        """create_guardian_agent returns a chain wired to the structured LLM."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        chain = create_guardian_agent(mock_llm)

        assert chain is not None
        mock_llm.with_structured_output.assert_called_once_with(FindingsList)

    def test_create_guardian_agent_accepts_custom_prompt(self, mock_llm):
        """create_guardian_agent accepts a custom prompt template."""
        from langchain_core.prompts import ChatPromptTemplate

        _bind_structured_output(mock_llm, FindingsList(findings=[]))
        custom = ChatPromptTemplate.from_messages(
            [("system", "custom system"), ("human", "{heatmap} {code_context}")]
        )

        chain = create_guardian_agent(mock_llm, prompt=custom)

        assert chain is not None


# ---------------------------------------------------------------------------
# find processing tests
# ---------------------------------------------------------------------------

class TestGuardianProcessesFindings:
    """Verify run_guardian returns findings from the mocked LLM."""

    def test_run_guardian_returns_findings_list(
        self, mock_llm, sample_heatmap, sample_threat_model
    ):
        """run_guardian returns the findings emitted by the structured LLM."""
        expected = [_make_valid_finding()]
        _bind_structured_output(mock_llm, FindingsList(findings=expected))

        result = run_guardian(
            mock_llm,
            sample_heatmap,
            "code context string",
            valid_files=["src/server.ts"],
            threat_model=sample_threat_model,
        )

        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0].category == "Broken Access Control"
        # run_guardian tags every emitted finding with its specialist identity (PR2).
        assert result[0].agent == "guardian"
        # Tagging must not disturb other fields emitted by the LLM.
        assert result[0].model_copy(update={"agent": None}) == expected[0]

    def test_run_guardian_invokes_chain_with_prompt_values(
        self, mock_llm, sample_heatmap
    ):
        """run_guardian passes heatmap, code_context, valid_files, threat_model,
        and graphify_report into the chain."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_guardian(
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
# graphify_report parameter tests
# ---------------------------------------------------------------------------

class TestGuardianGraphifyReportParam:
    """Verify graphify_report is accepted as an optional parameter."""

    def test_run_guardian_without_graphify_report_uses_placeholder(
        self, mock_llm, sample_heatmap
    ):
        """Omitting graphify_report still produces a valid (placeholder) value."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_guardian(mock_llm, sample_heatmap, "ctx")

        rendered = str(structured.invoke_calls[0])
        assert "No Graphify report available." in rendered

    def test_run_guardian_with_graphify_report_passes_it_through(
        self, mock_llm, sample_heatmap
    ):
        """A non-None graphify_report is forwarded unchanged to the chain."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))
        report = "## Symbol graph server.ts: changeProductChallenge (line 340)"

        run_guardian(mock_llm, sample_heatmap, "ctx", graphify_report=report)

        rendered = str(structured.invoke_calls[0])
        assert report in rendered


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

class TestGuardianEdgeCases:
    """Verify behaviour on empty/malformed inputs."""

    def test_empty_heatmap_passes_through(self, mock_llm):
        """An empty heatmap still runs the chain and returns any LLM findings."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_guardian(mock_llm, {}, "")

        assert isinstance(result, list)
        assert result == []

    def test_empty_code_context_passes_through(self, mock_llm, sample_heatmap):
        """Empty code context should not crash run_guardian."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_guardian(mock_llm, sample_heatmap, "")

        assert isinstance(result, list)

    def test_empty_findings_result(self, mock_llm, sample_heatmap):
        """When the LLM returns no findings, run_guardian returns an empty list."""
        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        result = run_guardian(mock_llm, sample_heatmap, "ctx")

        assert result == []

    def test_none_valid_files_defaults_to_empty(self, mock_llm, sample_heatmap):
        """Passing valid_files=None does not crash (defaults to [])."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_guardian(mock_llm, sample_heatmap, "ctx", valid_files=None)

        assert len(structured.invoke_calls) == 1

    def test_none_threat_model_defaults_to_empty(self, mock_llm, sample_heatmap):
        """Passing threat_model=None does not crash (defaults to {})."""
        structured = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        run_guardian(mock_llm, sample_heatmap, "ctx", threat_model=None)

        assert len(structured.invoke_calls) == 1

    def test_multiple_findings_preserved(self, mock_llm, sample_heatmap):
        """All findings returned by the LLM are preserved in order."""
        findings = [
            _make_valid_finding(issue_title="Issue A"),
            _make_valid_finding(
                issue_title="Issue B",
                start_line=10,
                end_line=20,
                category="Injection",
            ),
        ]
        _bind_structured_output(mock_llm, FindingsList(findings=findings))

        result = run_guardian(mock_llm, sample_heatmap, "ctx")

        assert len(result) == 2
        assert result[0].issue_title == "Issue A"
        assert result[1].issue_title == "Issue B"