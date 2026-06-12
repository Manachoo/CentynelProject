"""E2E test running the full pipeline with GitNexus (when available).

This test requires the ``gitnexus`` CLI binary to be installed and in PATH.
It is automatically skipped when gitnexus is not available.

The test creates a small fixture repo with intentional cross-file
vulnerabilities and runs the full audit pipeline.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import RunnableLambda

from ia_forense.agents.orchestrator.graph import run_audit
from ia_forense.models.schema import AuditFinding, FindingsList


# ---------------------------------------------------------------------------
# Skip if gitnexus is not available
# ---------------------------------------------------------------------------

def _gitnexus_available() -> bool:
    """Check if gitnexus CLI is installed and in PATH."""
    try:
        result = subprocess.run(
            ["gitnexus", "--version"],
            capture_output=True,
            timeout=5,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(
    not _gitnexus_available(),
    reason="gitnexus CLI not installed — skipping real GitNexus E2E test",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXTURE_REPO = Path(__file__).parent.parent / "fixtures" / "vulnerable-app"


class _MockLLM(Mock):
    """Mock LLM that returns a realistic finding for structured output."""

    def __init__(self):
        super().__init__(spec=BaseChatModel)
        structured_llm = Mock()
        self.with_structured_output.return_value = structured_llm
        structured_llm.invoke.return_value = FindingsList(findings=[
            AuditFinding(
                file_path="src/service.py",
                start_line=7,
                end_line=8,
                category="Injection",
                severity="Critical",
                blast_radius="Systemic",
                issue_title="SQL Injection via user_id",
                data_flow_trace=(
                    "1. controller.py:handle_get_user receives request.params['id']\n"
                    "2. service.py:get_user_by_id interpolates user_id into f-string\n"
                    "3. database.py:execute_query runs raw SQL"
                ),
                proof_of_concept="Send id='; DROP TABLE users; --' to delete all users",
                evidence="User input from HTTP params flows unsanitized through service layer into raw SQL query",
                suggested_fix="Use parameterized queries: execute_query('SELECT * FROM users WHERE id = ?', (user_id,))",
            ),
        ])


@pytest.fixture
def fixture_repo_path(tmp_path):
    """Copy the fixture repo to a temp directory for isolation."""
    dest = tmp_path / "vulnerable-app"
    shutil.copytree(FIXTURE_REPO, dest)
    return str(dest)


# ---------------------------------------------------------------------------
# E2E Tests
# ---------------------------------------------------------------------------


class TestE2EGitNexusPipeline:
    """E2E tests running the full pipeline with real gitnexus analyze."""

    def test_full_pipeline_with_gitnexus(self, fixture_repo_path):
        """Run full pipeline: SAST → gitnexus analyze → specialists → report."""
        heatmap = {
            "sast_findings": [
                "Potential SQL injection at src/service.py:8",
                "Missing authentication at src/controller.py:14",
            ],
            "hotspots": ["src/controller.py", "src/service.py", "src/database.py"],
            "status": "completed",
        }

        llm = _MockLLM()
        result = run_audit(
            llm,
            heatmap,
            code_context="",  # GitNexus mode — no code_context needed
            repo_path=fixture_repo_path,
        )

        # Pipeline must complete
        assert "report" in result
        assert "# Security Audit Report" in result["report"]

        # Findings should be produced
        assert len(result["findings"]) > 0

        # At least one finding should reference the injection
        finding_titles = [f.issue_title for f in result["findings"]]
        assert any("SQL" in title or "Injection" in title for title in finding_titles)

    def test_findings_include_blast_radius(self, fixture_repo_path):
        """Findings from GitNexus mode should include blast_radius."""
        heatmap = {
            "sast_findings": ["SQL injection at src/service.py:8"],
            "hotspots": ["src/service.py"],
            "status": "completed",
        }

        llm = _MockLLM()
        result = run_audit(
            llm,
            heatmap,
            code_context="",
            repo_path=fixture_repo_path,
        )

        for finding in result["findings"]:
            # blast_radius should be populated (not None) in GitNexus mode
            assert finding.blast_radius is not None
            assert finding.blast_radius in ("Isolated", "Modular", "Systemic")

    def test_gitnexus_available_set_true(self, fixture_repo_path):
        """State should reflect gitnexus_available=True after successful index."""
        heatmap = {
            "sast_findings": [],
            "hotspots": [],
            "status": "completed",
        }

        llm = _MockLLM()
        result = run_audit(
            llm,
            heatmap,
            code_context="",
            repo_path=fixture_repo_path,
        )

        assert result.get("gitnexus_available") is True
        assert result.get("degraded") is not True
