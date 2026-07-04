"""Tests for Graphify-related fields on OrchestratorState.

Verifies that OrchestratorState accepts repo_path, use_graphify,
degraded, and degraded_reason fields as defined in the Graphify integration spec.
"""

from typing import get_type_hints

from ia_forense.agents.orchestrator.graph import OrchestratorState


class TestOrchestratorStateGraphifyFields:
    """Verify OrchestratorState includes Graphify integration fields."""

    def test_repo_path_field_exists(self):
        """OrchestratorState has a repo_path field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "repo_path" in hints

    def test_use_graphify_field_exists(self):
        """OrchestratorState has a use_graphify field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "use_graphify" in hints

    def test_degraded_field_exists(self):
        """OrchestratorState has a degraded field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "degraded" in hints

    def test_degraded_reason_field_exists(self):
        """OrchestratorState has a degraded_reason field."""
        hints = get_type_hints(OrchestratorState, include_extras=True)
        assert "degraded_reason" in hints

    def test_state_accepts_graphify_fields(self):
        """OrchestratorState can be instantiated with all Graphify fields."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": [],
            "threat_model": {},
            "findings": [],
            "report": "",
            "repo_path": "/tmp/repo",
            "use_graphify": True,
            "degraded": False,
            "degraded_reason": None,
        }
        assert state["repo_path"] == "/tmp/repo"
        assert state["use_graphify"] is True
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
            "use_graphify": False,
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
            "use_graphify": False,
            "degraded": True,
            "degraded_reason": "graphify extract timed out after 120s",
        }
        assert state["degraded"] is True
        assert "timed out" in state["degraded_reason"]
