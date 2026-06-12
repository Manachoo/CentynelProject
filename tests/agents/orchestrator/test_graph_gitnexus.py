"""Tests for GitNexus integration in the orchestrator graph.

Covers:
- index_with_gitnexus node presence and positioning in the graph
- State flags (gitnexus_available, degraded, degraded_reason) set correctly
- Specialist nodes use two-step flow when gitnexus_available=True
- Specialist nodes fall back to code_context when gitnexus_available=False
- MCP client lifecycle (start before specialists, stop after)
- Degraded state propagation through the pipeline
"""

from __future__ import annotations

from unittest.mock import MagicMock, Mock, patch, call

import pytest
from langchain_core.language_models import BaseChatModel

from ia_forense.agents.orchestrator.graph import (
    OrchestratorState,
    build_orchestrator_graph,
    compile_orchestrator,
    run_audit,
)
from ia_forense.models.schema import AuditFinding, FindingsList


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_llm():
    """Mock LLM returning empty FindingsList by default."""
    llm = Mock(spec=BaseChatModel)
    mock_structured_llm = Mock()
    llm.with_structured_output.return_value = mock_structured_llm
    mock_structured_llm.invoke.return_value = FindingsList(findings=[])
    return llm


@pytest.fixture
def sample_heatmap():
    return {
        "sast_findings": ["Potential SQL injection at src/app.py:42"],
        "hotspots": ["src/app.py"],
        "status": "completed",
    }


@pytest.fixture
def sample_code_context():
    return "def get_user(user_id):\n    query = f'SELECT * FROM users WHERE id = {user_id}'\n"


@pytest.fixture
def sample_finding():
    return AuditFinding(
        file_path="src/app.py",
        start_line=42,
        end_line=43,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection",
        data_flow_trace="1. user input -> query",
        proof_of_concept="SQL injection via user_id",
        evidence="Unsanitized input to SQL query",
        suggested_fix="Use parameterized queries",
    )


# ---------------------------------------------------------------------------
# Phase 4: Graph Structure — index_with_gitnexus node
# ---------------------------------------------------------------------------


class TestIndexWithGitNexusNode:
    """Tests for the index_with_gitnexus node in the graph."""

    def test_graph_has_index_with_gitnexus_node(self, mock_llm):
        """The compiled graph must contain an index_with_gitnexus node."""
        graph = build_orchestrator_graph(mock_llm)
        node_names = set(graph.nodes.keys())
        assert "index_with_gitnexus" in node_names

    def test_index_node_positioned_before_threat_modeling(self, mock_llm):
        """index_with_gitnexus must connect to threat_modeling."""
        graph = build_orchestrator_graph(mock_llm)

        # Find edges originating from index_with_gitnexus
        index_edges = [
            edge for edge in graph.edges if edge[0] == "index_with_gitnexus"
        ]
        targets = {edge[1] for edge in index_edges}
        assert "threat_modeling" in targets

    def test_start_connects_to_index_node(self, mock_llm):
        """START must connect to index_with_gitnexus (not directly to threat_modeling)."""
        from langgraph.graph import START

        graph = build_orchestrator_graph(mock_llm)
        start_edges = [edge for edge in graph.edges if edge[0] == START]
        targets = {edge[1] for edge in start_edges}
        assert "index_with_gitnexus" in targets

    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_index_success_sets_gitnexus_available_true(self, mock_index, mock_client_cls, mock_llm):
        """When index_repo returns True, state['gitnexus_available'] = True."""
        from ia_forense.agents.orchestrator.graph import _index_with_gitnexus_node

        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client

        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/test-repo",
        }
        result = _index_with_gitnexus_node(state)
        assert result["gitnexus_available"] is True
        assert result.get("degraded") is not True

    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_index_failure_sets_degraded_true(self, mock_index, mock_llm):
        """When index_repo returns False, state['degraded'] = True with reason."""
        from ia_forense.agents.orchestrator.graph import _index_with_gitnexus_node

        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/test-repo",
        }
        result = _index_with_gitnexus_node(state)
        assert result["gitnexus_available"] is False
        assert result["degraded"] is True
        assert "degraded_reason" in result
        assert result["degraded_reason"] is not None

    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_index_skipped_when_no_repo_path(self, mock_index, mock_llm):
        """When repo_path is not set, index is skipped and degraded=True."""
        from ia_forense.agents.orchestrator.graph import _index_with_gitnexus_node

        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
        }
        result = _index_with_gitnexus_node(state)
        assert result["gitnexus_available"] is False
        # index_repo should NOT be called when repo_path is missing
        mock_index.assert_not_called()


# ---------------------------------------------------------------------------
# Phase 4: Specialist routing — two-step vs fallback
# ---------------------------------------------------------------------------


class TestSpecialistRouting:
    """Tests for specialist nodes choosing two-step vs fallback based on state."""

    @patch("ia_forense.agents.orchestrator.graph.run_guardian_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    def test_guardian_uses_two_step_when_gitnexus_available(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=True, guardian uses run_guardian_two_step."""
        from ia_forense.agents.orchestrator.graph import _run_guardian_node

        mock_two_step.return_value = ([], False)
        mock_mcp = MagicMock()

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": True,
            "degraded": False,
            "_mcp_client": mock_mcp,
        }
        _run_guardian_node(state, mock_llm)
        mock_two_step.assert_called_once()
        mock_standard.assert_not_called()

    @patch("ia_forense.agents.orchestrator.graph.run_guardian_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    def test_guardian_uses_fallback_when_gitnexus_unavailable(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=False, guardian uses run_guardian (standard)."""
        from ia_forense.agents.orchestrator.graph import _run_guardian_node

        mock_standard.return_value = []

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": False,
            "degraded": True,
        }
        _run_guardian_node(state, mock_llm)
        mock_standard.assert_called_once()
        mock_two_step.assert_not_called()

    @patch("ia_forense.agents.orchestrator.graph.run_hunter_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    def test_hunter_uses_two_step_when_gitnexus_available(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=True, hunter uses run_hunter_two_step."""
        from ia_forense.agents.orchestrator.graph import _run_hunter_node

        mock_two_step.return_value = ([], False)
        mock_mcp = MagicMock()

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": True,
            "degraded": False,
            "_mcp_client": mock_mcp,
        }
        _run_hunter_node(state, mock_llm)
        mock_two_step.assert_called_once()
        mock_standard.assert_not_called()

    @patch("ia_forense.agents.orchestrator.graph.run_hunter_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    def test_hunter_uses_fallback_when_gitnexus_unavailable(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=False, hunter uses run_hunter (standard)."""
        from ia_forense.agents.orchestrator.graph import _run_hunter_node

        mock_standard.return_value = []

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": False,
            "degraded": True,
        }
        _run_hunter_node(state, mock_llm)
        mock_standard.assert_called_once()
        mock_two_step.assert_not_called()

    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_inquisitor_uses_two_step_when_gitnexus_available(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=True, inquisitor uses run_inquisitor_two_step."""
        from ia_forense.agents.orchestrator.graph import _run_inquisitor_node

        mock_two_step.return_value = ([], False)
        mock_mcp = MagicMock()

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": True,
            "degraded": False,
            "_mcp_client": mock_mcp,
        }
        _run_inquisitor_node(state, mock_llm)
        mock_two_step.assert_called_once()
        mock_standard.assert_not_called()

    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor_two_step")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_inquisitor_uses_fallback_when_gitnexus_unavailable(
        self, mock_standard, mock_two_step, mock_llm
    ):
        """When gitnexus_available=False, inquisitor uses run_inquisitor (standard)."""
        from ia_forense.agents.orchestrator.graph import _run_inquisitor_node

        mock_standard.return_value = []

        state: OrchestratorState = {
            "heatmap": {"hotspots": []},
            "code_context": "some code",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "gitnexus_available": False,
            "degraded": True,
        }
        _run_inquisitor_node(state, mock_llm)
        mock_standard.assert_called_once()
        mock_two_step.assert_not_called()


# ---------------------------------------------------------------------------
# Phase 4: MCP client lifecycle
# ---------------------------------------------------------------------------


class TestMCPLifecycle:
    """Tests for MCP subprocess lifecycle in the graph."""

    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_mcp_client_started_after_successful_index(
        self, mock_index, mock_client_cls, mock_llm
    ):
        """MCP client is started when indexing succeeds."""
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client

        from ia_forense.agents.orchestrator.graph import _index_with_gitnexus_node

        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/test-repo",
        }
        result = _index_with_gitnexus_node(state)

        mock_client_cls.assert_called_once_with("/tmp/test-repo")
        mock_client.start.assert_called_once()
        assert result["gitnexus_available"] is True

    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_mcp_client_not_started_on_index_failure(
        self, mock_index, mock_client_cls, mock_llm
    ):
        """MCP client is NOT started when indexing fails."""
        from ia_forense.agents.orchestrator.graph import _index_with_gitnexus_node

        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/test-repo",
        }
        result = _index_with_gitnexus_node(state)

        mock_client_cls.return_value.start.assert_not_called()
        assert result["gitnexus_available"] is False

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.run_hunter_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_mcp_client_stopped_after_pipeline(
        self,
        mock_index,
        mock_client_cls,
        mock_inquisitor_ts,
        mock_hunter_ts,
        mock_guardian_ts,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
    ):
        """MCP client is stopped after all specialists complete."""
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_threat_modeling.return_value = {"threat_model": {}}

        run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        mock_client.stop.assert_called()

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.run_hunter_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor_two_step", return_value=([], False))
    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_mcp_client_stopped_even_on_specialist_failure(
        self,
        mock_index,
        mock_client_cls,
        mock_inquisitor_ts,
        mock_hunter_ts,
        mock_guardian_ts,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
    ):
        """MCP client is stopped even when a specialist raises an exception."""
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_hunter_ts.side_effect = RuntimeError("LLM API error")

        run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        # stop() must be called even on exception
        mock_client.stop.assert_called()


# ---------------------------------------------------------------------------
# Phase 4: Degraded state propagation
# ---------------------------------------------------------------------------


class TestDegradedPropagation:
    """Tests for degraded state flowing through the pipeline."""

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian", return_value=[])
    @patch("ia_forense.agents.orchestrator.graph.run_hunter", return_value=[])
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor", return_value=[])
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_degraded_state_reaches_synthesizer(
        self,
        mock_index,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
    ):
        """When index fails, degraded=True reaches the synthesizer node."""
        mock_threat_modeling.return_value = {"threat_model": {}}

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        assert result.get("degraded") is True
        assert result.get("gitnexus_available") is False

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian_two_step", return_value=([], True))
    @patch("ia_forense.agents.orchestrator.graph.run_hunter_two_step", return_value=([], True))
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor_two_step", return_value=([], True))
    @patch("ia_forense.agents.orchestrator.graph.GitNexusMCPClient")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=True)
    def test_two_step_degraded_sets_pipeline_degraded(
        self,
        mock_index,
        mock_client_cls,
        mock_inquisitor_ts,
        mock_hunter_ts,
        mock_guardian_ts,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
    ):
        """When a two-step specialist reports degraded, pipeline state reflects it."""
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_threat_modeling.return_value = {"threat_model": {}}

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        assert result.get("degraded") is True
