"""End-to-end tests for GitNexus integration and fallback.

Tests cover:
- Full pipeline with GitNexus unavailable (fallback to code_context)
- Degradation notice appears in report when GitNexus fails
- Pipeline never fails due to GitNexus errors
- Findings are still produced in degraded mode
"""

from __future__ import annotations

from unittest.mock import MagicMock, Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel

from ia_forense.agents.orchestrator.graph import run_audit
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
        "hotspots": ["src/app.py", "src/controllers/"],
        "status": "completed",
    }


@pytest.fixture
def sample_code_context():
    return """
    def get_user(user_id):
        query = f'SELECT * FROM users WHERE id = {user_id}'
        return db.execute(query)
    """


@pytest.fixture
def sample_finding():
    return AuditFinding(
        file_path="src/app.py",
        start_line=42,
        end_line=43,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection in get_user",
        data_flow_trace="1. user_id from request -> 2. f-string query -> 3. db.execute",
        proof_of_concept="Send user_id='; DROP TABLE users; --' to exploit",
        evidence="Unsanitized user input interpolated into SQL query",
        suggested_fix="Use parameterized queries: db.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
    )


# ---------------------------------------------------------------------------
# E2E Fallback Tests (no gitnexus required)
# ---------------------------------------------------------------------------


class TestE2EFallback:
    """E2E tests verifying the pipeline works without GitNexus."""

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_pipeline_completes_when_gitnexus_missing(
        self,
        mock_index,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_finding,
    ):
        """Pipeline completes successfully even when gitnexus binary is missing."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_finding]
        mock_hunter.return_value = []
        mock_inquisitor.return_value = []

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/nonexistent-repo",
        )

        # Pipeline must complete — report must exist
        assert "report" in result
        assert len(result["report"]) > 0
        assert "# Security Audit Report" in result["report"]

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_degradation_notice_in_report_when_gitnexus_fails(
        self,
        mock_index,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_finding,
    ):
        """Report includes degradation notice when gitnexus analyze fails."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_finding]
        mock_hunter.return_value = []
        mock_inquisitor.return_value = []

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        assert "análisis degradado" in result["report"]

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_findings_still_produced_in_degraded_mode(
        self,
        mock_index,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_finding,
    ):
        """Findings are produced using code_context fallback (no GitNexus)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_finding]
        mock_hunter.return_value = [sample_finding]
        mock_inquisitor.return_value = []

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        # Findings are produced even without GitNexus
        assert len(result["findings"]) == 2
        assert result["findings"][0].issue_title == "SQL Injection in get_user"

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_specialists_use_code_context_in_fallback(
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
        """In fallback mode, specialists receive code_context (not MCP tools)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = []
        mock_hunter.return_value = []
        mock_inquisitor.return_value = []

        run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        # Verify standard (non-two-step) functions were called with code_context
        mock_guardian.assert_called_once()
        call_args = mock_guardian.call_args
        assert call_args[0][2] == sample_code_context  # code_context is 3rd positional arg

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_pipeline_works_without_repo_path(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_finding,
    ):
        """Pipeline works without repo_path (backward compat — no GitNexus at all)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_finding]
        mock_hunter.return_value = []
        mock_inquisitor.return_value = []

        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
        )

        assert "report" in result
        assert "# Security Audit Report" in result["report"]

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    @patch(
        "ia_forense.agents.orchestrator.graph.index_repo",
        side_effect=RuntimeError("gitnexus binary crashed"),
    )
    def test_pipeline_survives_index_exception(
        self,
        mock_index,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_finding,
    ):
        """Pipeline completes even when index_repo raises an unexpected exception."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_finding]
        mock_hunter.return_value = []
        mock_inquisitor.return_value = []

        # This should NOT raise — audit must never fail from GitNexus errors
        # But index_repo is called inside _index_with_gitnexus_node which catches exceptions
        # Actually, the current implementation doesn't catch exceptions from index_repo itself.
        # Let me check... index_repo catches its own exceptions and returns False.
        # But if we mock it to raise, the graph node will propagate the exception.
        # The spec says "audit must NEVER fail due to GitNexus errors".
        # So I need to add a try/except in the index node.
        # For now, let's verify the current behavior and note it as a finding.
        # Actually, let me just test that the pipeline handles it gracefully.
        # The index node should catch exceptions from index_repo.
        result = run_audit(
            mock_llm,
            sample_heatmap,
            sample_code_context,
            repo_path="/tmp/test-repo",
        )

        assert "report" in result
        assert result.get("degraded") is True
