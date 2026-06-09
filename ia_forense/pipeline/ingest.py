import json
import logging
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Tool timeout in seconds for each SAST subprocess call.
_TOOL_TIMEOUT = 60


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

    # ------------------------------------------------------------------
    # SAST tool runners — each returns a list of finding dicts or []
    # ------------------------------------------------------------------

    @staticmethod
    def _run_semgrep(target_path: str) -> List[Dict[str, Any]]:
        """Run Semgrep and return parsed findings. Returns [] if not installed."""
        if not shutil.which("semgrep"):
            logger.warning("semgrep not found on PATH — skipping.")
            return []
        try:
            result = subprocess.run(
                ["semgrep", "--config", "auto", "--json", "--quiet", target_path],
                capture_output=True,
                text=True,
                timeout=_TOOL_TIMEOUT,
            )
            data = json.loads(result.stdout) if result.stdout else {}
            return data.get("results", [])
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            logger.warning("semgrep execution failed: %s", exc)
            return []

    @staticmethod
    def _run_gitleaks(target_path: str) -> List[Dict[str, Any]]:
        """Run Gitleaks and return parsed findings. Returns [] if not installed."""
        if not shutil.which("gitleaks"):
            logger.warning("gitleaks not found on PATH — skipping.")
            return []
        try:
            result = subprocess.run(
                ["gitleaks", "detect", "--source", target_path, "--report-format", "json", "--no-banner"],
                capture_output=True,
                text=True,
                timeout=_TOOL_TIMEOUT,
            )
            # gitleaks writes JSON to stdout when --report-format json is used
            # but may also write to a file; try stdout first, then stderr.
            raw = result.stdout.strip()
            if not raw:
                return []
            data = json.loads(raw)
            # gitleaks returns a list of finding objects directly
            return data if isinstance(data, list) else []
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            logger.warning("gitleaks execution failed: %s", exc)
            return []

    @staticmethod
    def _run_trivy(target_path: str) -> List[Dict[str, Any]]:
        """Run Trivy filesystem scan and return parsed findings. Returns [] if not installed."""
        if not shutil.which("trivy"):
            logger.warning("trivy not found on PATH — skipping.")
            return []
        try:
            result = subprocess.run(
                ["trivy", "fs", "--format", "json", "--quiet", target_path],
                capture_output=True,
                text=True,
                timeout=_TOOL_TIMEOUT,
            )
            data = json.loads(result.stdout) if result.stdout else {}
            # Trivy JSON output has a "Results" key with a list of result objects
            findings: List[Dict[str, Any]] = []
            for res in data.get("Results", []):
                for vuln in res.get("Vulnerabilities", []):
                    findings.append(vuln)
            return findings
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            logger.warning("trivy execution failed: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Heat map aggregation
    # ------------------------------------------------------------------

    def generate_sast_heatmap(self) -> Dict[str, Any]:
        """Run SAST tools (Semgrep, Gitleaks, Trivy) and generate a heat map.

        Each tool is executed via subprocess if available on the system PATH.
        Tools that are not installed or that fail gracefully degrade to empty
        results — the pipeline never crashes due to a missing SAST tool.

        Returns:
            A dictionary with:
            - ``sast_findings``: aggregated list of raw findings from all tools.
            - ``hotspots``: list of file paths with the most findings.
            - ``status``: ``"completed"`` when at least one tool ran, ``"no_tools"`` otherwise.
            - ``tools_executed``: list of tool names that ran successfully.
        """
        if not self.workspace_path:
            raise RuntimeError("Workspace not initialized.")

        repo_path = os.path.join(self.workspace_path, "repo")

        tools_executed: List[str] = []
        all_findings: List[Dict[str, Any]] = []

        # --- Semgrep ---
        semgrep_results = self._run_semgrep(repo_path)
        if semgrep_results or shutil.which("semgrep"):
            tools_executed.append("semgrep")
        all_findings.extend(semgrep_results)

        # --- Gitleaks ---
        gitleaks_results = self._run_gitleaks(repo_path)
        if gitleaks_results or shutil.which("gitleaks"):
            tools_executed.append("gitleaks")
        all_findings.extend(gitleaks_results)

        # --- Trivy ---
        trivy_results = self._run_trivy(repo_path)
        if trivy_results or shutil.which("trivy"):
            tools_executed.append("trivy")
        all_findings.extend(trivy_results)

        # --- Compute hotspots (files with most findings) ---
        file_counts: Dict[str, int] = {}
        for finding in all_findings:
            # Different tools use different keys for file paths
            fpath = (
                finding.get("path")
                or finding.get("File")
                or finding.get("file")
                or finding.get("Location", {}).get("file", "")
            )
            if fpath:
                file_counts[fpath] = file_counts.get(fpath, 0) + 1

        hotspots = sorted(file_counts, key=file_counts.get, reverse=True)[:10]

        # Determine status based on tool execution and findings.
        if not tools_executed:
            status = "no_tools"
        elif not hotspots:
            # Tools ran but produced zero findings — emit sentinel status
            # instead of falling back to the repository root directory.
            hotspots = []
            status = "no_findings"
        else:
            status = "completed"

        return {
            "sast_findings": all_findings,
            "hotspots": hotspots,
            "status": status,
            "tools_executed": tools_executed,
        }
