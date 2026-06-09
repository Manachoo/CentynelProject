import json
import os
import tempfile
from unittest.mock import patch, MagicMock

import pytest
from ia_forense.pipeline.ingest import IngestionPipeline

def test_ingestion_pipeline_ephemeral_cleanup():
    # We will use the current directory as a dummy local repo to clone
    local_repo = os.path.abspath(".")
    
    workspace_path = None
    with IngestionPipeline(repo_url=local_repo) as pipeline:
        workspace_path = pipeline.workspace_path
        assert workspace_path is not None
        assert os.path.exists(workspace_path)
        
        # Verify cloning worked by checking if repo dir exists inside
        assert os.path.exists(os.path.join(workspace_path, "repo"))
        
        # Test heatmap generation
        heatmap = pipeline.generate_sast_heatmap()
        assert heatmap["status"] in ("completed", "no_tools", "no_findings")
        assert isinstance(heatmap["hotspots"], list)

    # Verify that the context manager cleaned up the directory
    assert workspace_path is not None
    assert not os.path.exists(workspace_path)

def test_ingestion_pipeline_cleanup_on_exception():
    local_repo = os.path.abspath(".")
    workspace_path = None
    
    with pytest.raises(ValueError):
        with IngestionPipeline(repo_url=local_repo) as pipeline:
            workspace_path = pipeline.workspace_path
            assert os.path.exists(workspace_path)
            raise ValueError("Simulated error during execution")

    # Directory should still be cleaned up even if exception is raised
    assert workspace_path is not None
    assert not os.path.exists(workspace_path)


# ---------------------------------------------------------------------------
# SAST heatmap tests
# ---------------------------------------------------------------------------

class TestSASTHeatmap:
    """Tests for generate_sast_heatmap with mocked tool execution."""

    def test_heatmap_returns_proper_structure(self):
        """Heatmap dict has all required keys."""
        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert "sast_findings" in heatmap
            assert "hotspots" in heatmap
            assert "status" in heatmap
            assert "tools_executed" in heatmap
            assert isinstance(heatmap["sast_findings"], list)
            assert isinstance(heatmap["hotspots"], list)
            assert isinstance(heatmap["tools_executed"], list)
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which", return_value=None)
    def test_graceful_degradation_no_tools(self, mock_which):
        """When no SAST tools are installed, heatmap returns no_tools status."""
        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert heatmap["status"] == "no_tools"
            assert heatmap["tools_executed"] == []
            assert heatmap["sast_findings"] == []
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which")
    @patch("ia_forense.pipeline.ingest.subprocess.run")
    def test_semgrep_output_parsing(self, mock_run, mock_which):
        """Semgrep JSON output is correctly parsed into findings."""
        mock_which.side_effect = lambda tool: "/usr/bin/semgrep" if tool == "semgrep" else None

        semgrep_output = json.dumps({
            "results": [
                {"check_id": "python.sql-injection", "path": "src/db.py", "start": {"line": 10}},
                {"check_id": "python.xss", "path": "src/views.py", "start": {"line": 25}},
            ]
        })
        mock_run.return_value = MagicMock(stdout=semgrep_output, returncode=0)

        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert "semgrep" in heatmap["tools_executed"]
            assert len(heatmap["sast_findings"]) == 2
            assert heatmap["sast_findings"][0]["check_id"] == "python.sql-injection"
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which")
    @patch("ia_forense.pipeline.ingest.subprocess.run")
    def test_gitleaks_output_parsing(self, mock_run, mock_which):
        """Gitleaks JSON output is correctly parsed into findings."""
        def which_side_effect(tool):
            return "/usr/bin/gitleaks" if tool == "gitleaks" else None
        mock_which.side_effect = which_side_effect

        gitleaks_output = json.dumps([
            {"RuleID": "aws-access-key", "File": "config.py", "Line": 5},
        ])

        def run_side_effect(cmd, **kwargs):
            if "gitleaks" in cmd[0]:
                return MagicMock(stdout=gitleaks_output, returncode=0)
            return MagicMock(stdout="", returncode=1)
        mock_run.side_effect = run_side_effect

        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert "gitleaks" in heatmap["tools_executed"]
            assert len(heatmap["sast_findings"]) == 1
            assert heatmap["sast_findings"][0]["RuleID"] == "aws-access-key"
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which")
    @patch("ia_forense.pipeline.ingest.subprocess.run")
    def test_trivy_output_parsing(self, mock_run, mock_which):
        """Trivy JSON output is correctly parsed into findings."""
        def which_side_effect(tool):
            return "/usr/bin/trivy" if tool == "trivy" else None
        mock_which.side_effect = which_side_effect

        trivy_output = json.dumps({
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2023-1234", "PkgName": "requests"},
                    ]
                }
            ]
        })

        def run_side_effect(cmd, **kwargs):
            if "trivy" in cmd[0]:
                return MagicMock(stdout=trivy_output, returncode=0)
            return MagicMock(stdout="", returncode=1)
        mock_run.side_effect = run_side_effect

        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert "trivy" in heatmap["tools_executed"]
            assert len(heatmap["sast_findings"]) == 1
            assert heatmap["sast_findings"][0]["VulnerabilityID"] == "CVE-2023-1234"
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which")
    @patch("ia_forense.pipeline.ingest.subprocess.run")
    def test_hotspots_computed_from_findings(self, mock_run, mock_which):
        """Hotspots are computed from the file paths in aggregated findings."""
        mock_which.side_effect = lambda tool: f"/usr/bin/{tool}"

        semgrep_output = json.dumps({
            "results": [
                {"path": "src/db.py"},
                {"path": "src/db.py"},
                {"path": "src/views.py"},
            ]
        })

        def run_side_effect(cmd, **kwargs):
            if "semgrep" in cmd[0]:
                return MagicMock(stdout=semgrep_output, returncode=0)
            return MagicMock(stdout="{}", returncode=0)
        mock_run.side_effect = run_side_effect

        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            # src/db.py has 2 findings, should be the top hotspot
            assert heatmap["hotspots"][0] == "src/db.py"
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which")
    @patch("ia_forense.pipeline.ingest.subprocess.run")
    def test_no_findings_returns_sentinel_status(self, mock_run, mock_which):
        """When SAST tools run but find nothing, status is 'no_findings' and hotspots is empty."""
        # All tools are installed (they "run")
        mock_which.side_effect = lambda tool: f"/usr/bin/{tool}"

        # But all tools return empty results
        mock_run.return_value = MagicMock(stdout="{}", returncode=0)

        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert heatmap["status"] == "no_findings"
            assert heatmap["hotspots"] == []
            assert heatmap["sast_findings"] == []
            # Tools still executed (they ran, just found nothing)
            assert len(heatmap["tools_executed"]) > 0
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)

    @patch("ia_forense.pipeline.ingest.shutil.which", return_value=None)
    def test_no_tools_returns_no_tools_status(self, mock_which):
        """When no SAST tools are available, status is 'no_tools'."""
        pipeline = IngestionPipeline.__new__(IngestionPipeline)
        pipeline.repo_url = "dummy"
        pipeline._temp_dir = None
        pipeline.workspace_path = tempfile.mkdtemp()
        os.makedirs(os.path.join(pipeline.workspace_path, "repo"), exist_ok=True)

        try:
            heatmap = pipeline.generate_sast_heatmap()
            assert heatmap["status"] == "no_tools"
            assert heatmap["tools_executed"] == []
        finally:
            import shutil
            shutil.rmtree(pipeline.workspace_path, ignore_errors=True)
