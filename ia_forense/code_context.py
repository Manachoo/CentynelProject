"""Code context extractor for the security audit pipeline.

Selects and reads source files from a repository, prioritising SAST hotspot
files, and assembles them into a single context string that fits within a
configurable token budget (approximated as 4 chars ≈ 1 token).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Set

logger = logging.getLogger(__name__)

# Directories to always skip when walking the repo.
_SKIP_DIRS: Set[str] = {
    "__pycache__",
    ".git",
    "node_modules",
    "venv",
    ".venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".eggs",
}

# File extensions considered as source code.
_SOURCE_EXTENSIONS: Set[str] = {
    ".py",
    ".js",
    ".ts",
    ".go",
    ".java",
    ".rb",
    ".rs",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".php",
    ".swift",
    ".kt",
}

# Approximate token-to-character ratio.
_CHARS_PER_TOKEN = 4


def _is_binary(path: Path) -> bool:
    """Return True if *path* appears to be a binary file.

    Reads the first 8 KB and checks for null bytes.
    """
    try:
        chunk = path.read_bytes()[:8192]
        return b"\x00" in chunk
    except OSError:
        return True


def _collect_source_files(repo_path: Path) -> List[Path]:
    """Walk *repo_path* and return all source-code files, excluding skipped dirs."""
    source_files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_path):
        # Prune skipped directories in-place so os.walk doesn't descend.
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]

        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in _SOURCE_EXTENSIONS:
                source_files.append(fpath)

    return source_files


def _read_file_safe(path: Path) -> str:
    """Read *path* as UTF-8 text, returning empty string on failure."""
    try:
        if _is_binary(path):
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        logger.debug("Could not read file: %s", path)
        return ""


def _format_file_block(rel_path: str, content: str) -> str:
    """Format a single file's content with a header for the context string."""
    return f"--- {rel_path} ---\n{content}\n"

def extract_code_context(
    repo_path: Path,
    heatmap: Dict[str, Any],
    token_budget: int = 8000,
) -> str:
    """Build a code-context string from repo files, prioritised by SAST hotspots.

    Algorithm:
        1. Resolve hotspot paths from *heatmap* and read them first.
        2. Fill remaining budget with other source files sorted by size
           (smallest first) to maximise coverage.
        3. Truncate the last file if it would exceed the budget rather than
           skipping it entirely.

    Args:
        repo_path: Root directory of the cloned repository.
        heatmap: SAST heatmap dict (must contain ``"hotspots"`` key).
        token_budget: Maximum token budget (approx. 4 chars ≈ 1 token).

    Returns:
        Concatenated source-code string with file headers.
    """
    repo_path = Path(repo_path).resolve()
    char_budget = token_budget * _CHARS_PER_TOKEN

    # --- Phase 1: Hotspot files (highest priority) ---
    hotspots: List[str] = heatmap.get("hotspots", [])
    # Collect hotspot file paths preserving heatmap order (priority order).
    hotspot_file_list: List[Path] = []
    seen_hotspot_files: Set[str] = set()

    for entry in hotspots:
        entry_path = Path(entry)
        if not entry_path.is_absolute():
            entry_path = repo_path / entry_path
        entry_path = entry_path.resolve()

        if entry_path.is_file():
            key = str(entry_path)
            if key not in seen_hotspot_files:
                hotspot_file_list.append(entry_path)
                seen_hotspot_files.add(key)
        elif entry_path.is_dir():
            for child in sorted(entry_path.rglob("*")):
                if child.is_file() and child.suffix.lower() in _SOURCE_EXTENSIONS:
                    key = str(child.resolve())
                    if key not in seen_hotspot_files:
                        hotspot_file_list.append(child.resolve())
                        seen_hotspot_files.add(key)

    # Read hotspot files first (in priority order).
    context_parts: List[str] = []
    chars_used = 0
    seen_files: Set[str] = set()

    for fpath in hotspot_file_list:
        content = _read_file_safe(fpath)
        if not content:
            continue

        rel = fpath.relative_to(repo_path).as_posix()
        block = _format_file_block(rel, content)
        block_chars = len(block)

        if chars_used + block_chars <= char_budget:
            context_parts.append(block)
            chars_used += block_chars
            seen_files.add(str(fpath))
        else:
            # Truncate to fit remaining budget.
            remaining = char_budget - chars_used
            if remaining > 0:
                truncated = block[:remaining]
                context_parts.append(truncated)
                chars_used += remaining
            break  # Budget exhausted.

    # --- Phase 2: Remaining source files (smallest first) ---
    all_source = _collect_source_files(repo_path)
    remaining_files = [
        f for f in all_source
        if str(f.resolve()) not in seen_files
    ]

    # Sort by file size (smallest first) to maximise file count within budget.
    remaining_files.sort(key=lambda f: f.stat().st_size)

    for fpath in remaining_files:
        content = _read_file_safe(fpath)
        if not content:
            continue

        rel = fpath.relative_to(repo_path).as_posix()
        block = _format_file_block(rel, content)
        block_chars = len(block)

        if chars_used + block_chars <= char_budget:
            context_parts.append(block)
            chars_used += block_chars
        else:
            # Truncate last file to fill remaining budget.
            remaining = char_budget - chars_used
            if remaining > 0:
                truncated = block[:remaining]
                context_parts.append(truncated)
            break  # Budget exhausted.

    return "".join(context_parts)


def collect_file_inventory(repo_path: Path, max_files: int = 200) -> List[str]:
    """Return relative POSIX paths of source files, capped at *max_files*.

    Reuses ``_collect_source_files`` to walk the repository and filter by
    extension / skipped directories.  Paths are returned in discovery order
    (OS walk order), truncated to *max_files* entries.

    Args:
        repo_path: Root directory of the cloned repository.
        max_files: Maximum number of paths to return (default 200).

    Returns:
        A list of relative POSIX path strings.
    """
    repo_path = Path(repo_path).resolve()
    source_files = _collect_source_files(repo_path)

    result: List[str] = []
    for fpath in source_files:
        if len(result) >= max_files:
            break
        result.append(fpath.relative_to(repo_path).as_posix())

    return result
