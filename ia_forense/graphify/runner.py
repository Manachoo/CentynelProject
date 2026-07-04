import os
import sys
import subprocess
from pathlib import Path
from typing import Optional


def run_graphify(repo_path: str) -> Optional[str]:
    """Run Graphify on the repository and return the resulting GRAPH_REPORT.md."""
    # Check if graphify is installed
    result = subprocess.run(
        ["graphify", "--version"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        # Install graphify if not found
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "graphify"],
            check=True,
        )

    # Build the graphify command
    cmd = ["graphify", "extract", repo_path]
    # When using an OpenAI-compatible endpoint (like OpenRouter), tell Graphify explicitly
    if os.environ.get("OPENAI_BASE_URL"):
        cmd += ["--backend", "openai"]
    elif os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        cmd += ["--backend", "gemini"]
    elif os.environ.get("ANTHROPIC_API_KEY"):
        cmd += ["--backend", "claude"]

    # Run graphify with explicitly copied environment to ensure API keys injected
    # via os.environ in cli.py are properly inherited by the child process.
    current_env = os.environ.copy()
    try:
        result = subprocess.run(
            cmd,
            check=True,
            env=current_env,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Graphify failed with exit code {e.returncode}.\nSTDOUT: {e.stdout}\nSTDERR: {e.stderr}")
    
    # Read the report
    report_path = Path(repo_path) / "graphify-out" / "GRAPH_REPORT.md"
    if report_path.exists():
        return report_path.read_text(encoding="utf-8")
    
    return None
