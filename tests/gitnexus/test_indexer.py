"""Unit tests for the GitNexus indexer module.

Tests cover:
- Successful indexing via subprocess.run
- Indexing failure (non-zero exit code)
- Indexing timeout (>120s)
- Idempotent skip when .gitnexus/ directory already exists
"""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


class TestIndexRepo:
    """Tests for index_repo() function."""

    def test_success_calls_gitnexus_analyze(self, tmp_path: Path):
        """index_repo calls 'gitnexus analyze' with correct cwd and 120s timeout."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="")

            result = index_repo(tmp_path)

            assert result is True
            mock_run.assert_called_once_with(
                ["gitnexus", "analyze"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                timeout=120,
            )

    def test_success_returns_true(self, tmp_path: Path):
        """index_repo returns True on successful indexing."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="")

            assert index_repo(tmp_path) is True

    def test_failure_returns_false(self, tmp_path: Path):
        """index_repo returns False when gitnexus analyze exits non-zero."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=1,
                stderr="Error: unsupported language",
            )

            result = index_repo(tmp_path)

            assert result is False

    def test_timeout_returns_false(self, tmp_path: Path):
        """index_repo returns False when indexing exceeds the timeout."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.side_effect = subprocess.TimeoutExpired(
                cmd=["gitnexus", "analyze"],
                timeout=120,
            )

            result = index_repo(tmp_path)

            assert result is False

    def test_idempotent_skip_when_gitnexus_dir_exists(self, tmp_path: Path):
        """index_repo skips indexing when .gitnexus/ directory already exists."""
        from ia_forense.gitnexus.indexer import index_repo

        # Create .gitnexus/ directory to simulate previous indexing
        (tmp_path / ".gitnexus").mkdir()

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            result = index_repo(tmp_path)

            assert result is True
            mock_run.assert_not_called()

    def test_custom_timeout(self, tmp_path: Path):
        """index_repo respects a custom timeout parameter."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="")

            index_repo(tmp_path, timeout=60)

            mock_run.assert_called_once_with(
                ["gitnexus", "analyze"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                timeout=60,
            )

    def test_file_not_found_returns_false(self, tmp_path: Path):
        """index_repo returns False when gitnexus binary is not found."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError("gitnexus not found")

            result = index_repo(tmp_path)

            assert result is False

    def test_accepts_string_path(self, tmp_path: Path):
        """index_repo accepts a string path (not just Path objects)."""
        from ia_forense.gitnexus.indexer import index_repo

        with patch("ia_forense.gitnexus.indexer.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="")

            result = index_repo(str(tmp_path))

            assert result is True
            mock_run.assert_called_once()
