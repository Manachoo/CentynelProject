"""Tests for new GitNexus-related fields on OrchestratorState.

Verifies that OrchestratorState accepts repo_path, gitnexus_available,
degraded, and degraded_reason fields as defined in the GitNexus integration spec.
"""

from typing import get_type_hints

from ia_forense.agents.orchestrator.graph import OrchestratorState


class TestOrchestratorStateGitNexusFields:
    """Verify OrchestratorState includes GitNexus integration fields."""

    def test_repo_path_field_exists(self):
        """OrchestratorState has a repo_path field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "repo_path" in hints

    def test_gitnexus_available_field_exists(self):
        """OrchestratorState has a gitnexus_available field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "gitnexus_available" in hints

    def test_degraded_field_exists(self):
        """OrchestratorState has a degraded field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "degraded" in hints

    def test_degraded_reason_field_exists(self):
        """OrchestratorState has a degraded_reason field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "degraded_reason" in hints

    def test_state_accepts_gitnexus_fields(self):
        """OrchestratorState can be instantiated with all new GitNexus fields."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/repo",
            "gitnexus_available": True,
            "degraded": False,
            "degraded_reason": None,
        }
        assert state["repo_path"] == "/tmp/repo"
        assert state["gitnexus_available"] is True
        assert state["degraded"] is False
        assert state["degraded_reason"] is None

    def test_state_repo_path_can_be_none(self):
        """repo_path can be None (e.g., when no repo is cloned yet)."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": None,
            "gitnexus_available": False,
            "degraded": False,
            "degraded_reason": None,
        }
        assert state["repo_path"] is None

    def test_state_degraded_with_reason(self):
        """degraded=True with a degraded_reason string is valid."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/repo",
            "gitnexus_available": False,
            "degraded": True,
            "degraded_reason": "gitnexus analyze timed out after 120s",
        }
        assert state["degraded"] is True
        assert "timed out" in state["degraded_reason"]
