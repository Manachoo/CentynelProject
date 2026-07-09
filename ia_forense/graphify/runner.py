import os
import sys
import subprocess
from pathlib import Path
from typing import Optional

# Hard-coded exclusion patterns for code-only graphify runs.
# These are appended to a temporary .graphifyignore so graphify skips
# non-code binary/asset files and parses source purely with tree-sitter.
IGNORE_PATTERNS = [
    # Images
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.svg",
    # PDFs / papers
    "*.pdf",
    # Documents that graphify routes to semantic LLM extraction
    # (YAML kept — infra/CI configs are valuable for SAST)
    "*.md",
    "*.mdx",
    "*.qmd",
    "*.txt",
    "*.rst",
    "*.html",
    "*.docx",
    "*.doc",
    "*.odt",
    "*.xlsx",
]

# Delimiter that marks the ia-forense-managed block appended to .graphifyignore.
DELIMITER = "# --- ia-forense managed patterns (do not edit) ---"


def _compose_ignore_content(existing: Optional[str]) -> str:
    """Build the .graphifyignore body: existing rules + managed patterns."""
    managed = DELIMITER + "\n" + "\n".join(IGNORE_PATTERNS) + "\n"
    if existing is None:
        return managed
    # Ensure existing block ends with a newline before appending.
    if not existing.endswith("\n"):
        existing = existing + "\n"
    return existing + "\n" + managed


def run_graphify(repo_path: str) -> Optional[str]:
    """Run Graphify on the repository and return the resulting GRAPH_REPORT.md.

    Code-only mode: a temporary ``.graphifyignore`` is created (or merged into
    an existing one) before ``graphify extract`` and restored/removed afterwards
    in a ``finally`` block. The ``--backend`` flag is selected based on which
    LLM provider credentials are available in the environment so YAML configs
    and other text files are routed to semantic extraction by the LLM.
    """
    # Check if graphify is installed
    result = subprocess.run(
        ["graphify", "--version"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        # Install graphify if not found (CLI binary is `graphify`)
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "graphifyy"],
            check=True,
        )

    # --- Manage .graphifyignore (backup + append / create) ---
    ignore_path = Path(repo_path) / ".graphifyignore"
    backup_path = Path(repo_path) / ".graphifyignore.bak"
    created_new = False
    existed_backup = False

    if ignore_path.exists():
        original = ignore_path.read_text(encoding="utf-8")
        backup_path.write_text(original, encoding="utf-8")
        ignore_path.write_text(
            _compose_ignore_content(original), encoding="utf-8"
        )
        existed_backup = True
    else:
        ignore_path.write_text(
            _compose_ignore_content(None), encoding="utf-8"
        )
        created_new = True

    # Select the LLM backend based on which provider credentials are present.
    # YAML configs (and other text docs not in IGNORE_PATTERNS) require the
    # LLM backend for semantic extraction; failing to pass --backend lets
    # graphify auto-detect and potentially hang on large doc sets.
    cmd = ["graphify", "extract", repo_path]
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
            timeout=300,  # 5 minutes max for graphify extract
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(
            f"Graphify failed with exit code {e.returncode}.\n"
            f"STDOUT: {e.stdout}\nSTDERR: {e.stderr}"
        )
    finally:
        # Restore original .graphifyignore or remove the temp one so the
        # filesystem is identical to the pre-execution state.
        if existed_backup:
            ignore_path.write_text(
                backup_path.read_text(encoding="utf-8"), encoding="utf-8"
            )
            backup_path.unlink()
        elif created_new and ignore_path.exists():
            ignore_path.unlink()

    # Read the report
    report_path = Path(repo_path) / "graphify-out" / "GRAPH_REPORT.md"
    if report_path.exists():
        return report_path.read_text(encoding="utf-8")

    return None