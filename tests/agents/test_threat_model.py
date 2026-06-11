"""Unit tests for the threat modeling pre-analysis agent.

Tests cover:
- run_threat_modeling success path (LLM returns valid ThreatModel)
- run_threat_modeling graceful degradation (LLM raises exception)
- format_threat_model with empty and populated dicts
"""

from unittest.mock import Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel

from ia_forense.agents.orchestrator.threat_model import (
    format_threat_model,
    run_threat_modeling,
)
from ia_forense.models.schema import ThreatModel


@pytest.fixture
def mock_llm():
    """Create a mock LLM for testing."""
    return Mock(spec=BaseChatModel)


@pytest.fixture
def sample_heatmap():
    """Sample SAST heatmap for testing."""
    return {
        "sast_findings": ["Potential SQL injection at src/app.py:42"],
        "hotspots": ["src/app.py"],
        "status": "completed",
    }


@pytest.fixture
def sample_code_context():
    """Sample code context for testing."""
    return "def get_user(user_id):\n    query = f'SELECT * FROM users WHERE id = {user_id}'\n    return db.execute(query)"


# ---------------------------------------------------------------------------
# run_threat_modeling — success path (Warning 2)
# ---------------------------------------------------------------------------


class TestRunThreatModelingSuccess:
    """Verify run_threat_modeling returns threat model data on success."""

    @patch("ia_forense.agents.orchestrator.threat_model.create_threat_modeling_agent")
    def test_returns_threat_model_data(self, mock_create_agent, mock_llm, sample_heatmap, sample_code_context):
        """On success, returned state dict contains the threat model data."""
        expected_tm = ThreatModel(
            attack_surfaces=["API", "Auth"],
            technology_risks=["SQL injection in raw queries"],
            structural_weaknesses=["Monolithic architecture"],
            recommended_focus_areas=["Input validation"],
        )

        mock_chain = Mock()
        mock_chain.invoke.return_value = expected_tm
        mock_create_agent.return_value = mock_chain

        result = run_threat_modeling(mock_llm, sample_heatmap, sample_code_context)

        assert "threat_model" in result
        tm_data = result["threat_model"]
        assert tm_data["attack_surfaces"] == ["API", "Auth"]
        assert tm_data["technology_risks"] == ["SQL injection in raw queries"]
        assert tm_data["structural_weaknesses"] == ["Monolithic architecture"]
        assert tm_data["recommended_focus_areas"] == ["Input validation"]

    @patch("ia_forense.agents.orchestrator.threat_model.create_threat_modeling_agent")
    def test_chain_invoked_with_correct_inputs(self, mock_create_agent, mock_llm, sample_heatmap, sample_code_context):
        """The chain is invoked with heatmap and code_context."""
        mock_chain = Mock()
        mock_chain.invoke.return_value = ThreatModel()
        mock_create_agent.return_value = mock_chain

        run_threat_modeling(mock_llm, sample_heatmap, sample_code_context)

        mock_chain.invoke.assert_called_once_with({
            "heatmap": str(sample_heatmap),
            "code_context": sample_code_context,
        })


# ---------------------------------------------------------------------------
# run_threat_modeling — graceful degradation (Warning 3)
# ---------------------------------------------------------------------------


class TestRunThreatModelingDegradation:
    """Verify run_threat_modeling returns empty dict on LLM failure."""

    @patch("ia_forense.agents.orchestrator.threat_model.create_threat_modeling_agent")
    def test_returns_empty_on_llm_exception(self, mock_create_agent, mock_llm, sample_heatmap, sample_code_context):
        """When the LLM raises an exception, returns {"threat_model": {}}."""
        mock_chain = Mock()
        mock_chain.invoke.side_effect = Exception("LLM API timeout")
        mock_create_agent.return_value = mock_chain

        result = run_threat_modeling(mock_llm, sample_heatmap, sample_code_context)

        assert result == {"threat_model": {}}

    @patch("ia_forense.agents.orchestrator.threat_model.create_threat_modeling_agent")
    def test_returns_empty_on_chain_creation_failure(self, mock_create_agent, mock_llm, sample_heatmap, sample_code_context):
        """When chain creation fails, returns {"threat_model": {}}."""
        mock_create_agent.side_effect = RuntimeError("Structured output not supported")

        result = run_threat_modeling(mock_llm, sample_heatmap, sample_code_context)

        assert result == {"threat_model": {}}


# ---------------------------------------------------------------------------
# format_threat_model (Warning 4)
# ---------------------------------------------------------------------------


class TestFormatThreatModel:
    """Verify format_threat_model rendering behavior."""

    def test_empty_dict_returns_empty_string(self):
        """format_threat_model({}) returns an empty string."""
        assert format_threat_model({}) == ""

    def test_none_returns_empty_string(self):
        """format_threat_model(None) returns an empty string."""
        assert format_threat_model(None) == ""

    def test_populated_dict_contains_header(self):
        """A populated threat model dict produces output with the expected header."""
        tm = {
            "attack_surfaces": ["API", "Auth"],
            "technology_risks": ["SQL injection"],
            "structural_weaknesses": ["Monolith"],
            "recommended_focus_areas": ["Input validation"],
        }
        result = format_threat_model(tm)

        assert "## Threat Model Context" in result

    def test_populated_dict_contains_all_sections(self):
        """All sections are rendered when data is present."""
        tm = {
            "attack_surfaces": ["API"],
            "technology_risks": ["JWT weakness"],
            "structural_weaknesses": ["No rate limiting"],
            "recommended_focus_areas": ["Session management"],
        }
        result = format_threat_model(tm)

        assert "**Attack Surfaces:**" in result
        assert "- API" in result
        assert "**Technology Risks:**" in result
        assert "- JWT weakness" in result
        assert "**Structural Weaknesses:**" in result
        assert "- No rate limiting" in result
        assert "**Recommended Focus Areas:**" in result
        assert "- Session management" in result

    def test_partial_dict_omits_missing_sections(self):
        """Sections with empty lists are omitted from output."""
        tm = {"attack_surfaces": ["API"]}
        result = format_threat_model(tm)

        assert "## Threat Model Context" in result
        assert "**Attack Surfaces:**" in result
        assert "**Technology Risks:**" not in result
        assert "**Structural Weaknesses:**" not in result
        assert "**Recommended Focus Areas:**" not in result
