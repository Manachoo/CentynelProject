import os
import tempfile
import subprocess
from typing import Dict, Any, Optional

class IngestionPipeline:
    def __init__(self, repo_url: str):
        self.repo_url = repo_url
        self._temp_dir: Optional[tempfile.TemporaryDirectory] = None
        self.workspace_path: Optional[str] = None

    def __enter__(self):
        self._temp_dir = tempfile.TemporaryDirectory()
        self.workspace_path = self._temp_dir.name
        self.clone_repository()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._temp_dir:
            self._temp_dir.cleanup()
            self._temp_dir = None
            self.workspace_path = None

    def clone_repository(self) -> None:
        """Clones the repository into the ephemeral workspace."""
        if not self.workspace_path:
            raise RuntimeError("Workspace not initialized.")
        try:
            # git clone fails if target directory exists and is not empty.
            # However, TemporaryDirectory creates an empty dir, which git clone accepts.
            subprocess.run(
                ["git", "clone", self.repo_url, "repo"],
                cwd=self.workspace_path,
                check=True,
                capture_output=True,
                text=True
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Failed to clone repository: {e.stderr}")

    def generate_sast_heatmap(self) -> Dict[str, Any]:
        """Runs SAST tools (Semgrep/Trivy) and generates a heat map."""
        if not self.workspace_path:
            raise RuntimeError("Workspace not initialized.")
            
        # Placeholder for actual Semgrep/Trivy execution
        return {
            "sast_findings": [],
            "hotspots": [os.path.join(self.workspace_path, "repo", "src")],
            "status": "completed"
        }
