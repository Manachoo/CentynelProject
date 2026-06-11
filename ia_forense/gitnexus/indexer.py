"""GitNexus indexer — runs `gitnexus analyze` on a repository.

The indexer builds a code graph (symbols, call relationships, execution flows)
inside the target repo's ``.gitnexus/`` directory.  Indexing is idempotent:
if the directory already exists the step is skipped.
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path
from typing import Union

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 120  # seconds


def _format_subprocess_error(exc: subprocess.SubprocessError) -> str:
    """Build a human-readable message from a subprocess error."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"gitnexus analyze timed out after {exc.timeout}s"
    if isinstance(exc, subprocess.CalledProcessError):
        return f"gitnexus analyze exited with code {exc.returncode}"
    return str(exc)


def index_repo(
    repo_path: Union[str, Path],
    timeout: int = _DEFAULT_TIMEOUT,
) -> bool:
    """Run ``gitnexus analyze`` on *repo_path*.

    Args:
        repo_path: Absolute path to the cloned repository.
        timeout: Maximum seconds to wait for indexing (default 120).

    Returns:
        ``True`` if indexing succeeded or was skipped (idempotent),
        ``False`` on any error (timeout, non-zero exit, missing binary).
    """
    repo = Path(repo_path)

    # Idempotent: skip if .gitnexus/ already exists
    if (repo / ".gitnexus").is_dir():
        logger.info("GitNexus index already exists at %s — skipping", repo)
        return True

    try:
        result = subprocess.run(
            ["gitnexus", "analyze"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        logger.warning("GitNexus index timed out after %ds on %s", timeout, repo)
        return False
    except FileNotFoundError:
        logger.warning("gitnexus binary not found — indexing skipped")
        return False

    if result.returncode != 0:
        logger.warning(
            "GitNexus index failed (exit %d): %s",
            result.returncode,
            result.stderr.strip(),
        )
        return False

    return True
