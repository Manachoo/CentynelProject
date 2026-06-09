"""Tests for ia_forense.code_context.extract_code_context."""

from pathlib import Path

import pytest

from ia_forense.code_context import collect_file_inventory, extract_code_context


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    """Create a small repo structure for testing."""
    # Hotspot file
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("def main():\n    print('hello')\n")
    (src / "utils.py").write_text("def helper():\n    return 42\n")

    # Non-hotspot file
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "core.py").write_text("class Core:\n    pass\n")

    # File that should be skipped
    cache = tmp_path / "__pycache__"
    cache.mkdir()
    (cache / "cached.pyc").write_bytes(b"\x00\x01\x02")

    # Non-source file (should be ignored)
    (tmp_path / "README.md").write_text("# Readme\n")

    return tmp_path


class TestHotspotPriority:
    """Hotspot files should be included first."""

    def test_hotspot_files_included(self, sample_repo: Path):
        heatmap = {"hotspots": ["src/app.py"]}
        result = extract_code_context(sample_repo, heatmap)
        assert "src/app.py" in result
        assert "def main()" in result

    def test_hotspot_directory_includes_children(self, sample_repo: Path):
        heatmap = {"hotspots": ["src"]}
        result = extract_code_context(sample_repo, heatmap)
        assert "src/app.py" in result
        assert "src/utils.py" in result

    def test_non_hotspot_files_included_when_budget_allows(self, sample_repo: Path):
        heatmap = {"hotspots": ["src/app.py"]}
        result = extract_code_context(sample_repo, heatmap, token_budget=8000)
        # lib/core.py should also be included since budget is large
        assert "lib/core.py" in result

    def test_empty_hotspots_falls_back_to_all_files(self, sample_repo: Path):
        heatmap = {"hotspots": []}
        result = extract_code_context(sample_repo, heatmap)
        assert "src/app.py" in result
        assert "lib/core.py" in result


class TestBudgetTruncation:
    """Token budget should limit output size."""

    def test_truncates_when_budget_exceeded(self, sample_repo: Path):
        # Very small budget: 10 tokens = 40 chars
        heatmap = {"hotspots": ["src/app.py", "src/utils.py", "lib/core.py"]}
        result = extract_code_context(sample_repo, heatmap, token_budget=10)
        # Should have some content but not all files
        assert len(result) <= 40

    def test_zero_budget_returns_empty(self, sample_repo: Path):
        heatmap = {"hotspots": ["src/app.py"]}
        result = extract_code_context(sample_repo, heatmap, token_budget=0)
        assert result == ""

    def test_large_budget_includes_all_files(self, sample_repo: Path):
        heatmap = {"hotspots": []}
        result = extract_code_context(sample_repo, heatmap, token_budget=100000)
        assert "src/app.py" in result
        assert "src/utils.py" in result
        assert "lib/core.py" in result

    def test_truncates_last_file_partially(self, tmp_path: Path):
        """When the last file doesn't fit, it's truncated, not skipped."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "small.py").write_text("x = 1\n")
        (src / "big.py").write_text("y = 2\n" * 100)

        heatmap = {"hotspots": ["src/small.py", "src/big.py"]}
        # Budget allows small.py + partial big.py
        # small.py block ≈ 25 chars, big.py block ≈ 610 chars
        # Set budget so only small.py + part of big.py fits
        result = extract_code_context(tmp_path, heatmap, token_budget=20)
        assert "src/small.py" in result
        # big.py should be partially included (truncated)
        assert "src/big.py" in result


class TestDirectorySkipping:
    """Certain directories should always be skipped."""

    def test_skips_pycache(self, sample_repo: Path):
        heatmap = {"hotspots": []}
        result = extract_code_context(sample_repo, heatmap)
        assert "__pycache__" not in result
        assert "cached.pyc" not in result

    def test_skips_git_directory(self, tmp_path: Path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config.py").write_text("# git config\n")

        src = tmp_path / "src"
        src.mkdir()
        (src / "main.py").write_text("print('hi')\n")

        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert ".git" not in result
        assert "src/main.py" in result

    def test_skips_node_modules(self, tmp_path: Path):
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "pkg.js").write_text("module.exports = {};\n")

        src = tmp_path / "src"
        src.mkdir()
        (src / "app.js").write_text("console.log('hi');\n")

        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert "node_modules" not in result
        assert "src/app.js" in result

    def test_skips_venv(self, tmp_path: Path):
        venv = tmp_path / "venv"
        venv.mkdir()
        (venv / "lib.py").write_text("# venv lib\n")

        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert "venv" not in result


class TestEdgeCases:
    """Edge cases and error handling."""

    def test_nonexistent_hotspot_path_ignored(self, sample_repo: Path):
        heatmap = {"hotspots": ["nonexistent/file.py"]}
        result = extract_code_context(sample_repo, heatmap)
        # Should not crash, should still include other files
        assert isinstance(result, str)

    def test_empty_repo(self, tmp_path: Path):
        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert result == ""

    def test_binary_files_skipped(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "image.py").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
        (src / "code.py").write_text("x = 1\n")

        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert "code.py" in result

    def test_heatmap_without_hotspots_key(self, sample_repo: Path):
        heatmap = {}
        result = extract_code_context(sample_repo, heatmap)
        assert isinstance(result, str)
        # Should still include source files
        assert "src/app.py" in result

    def test_non_source_files_excluded(self, sample_repo: Path):
        """README.md and other non-source files should not be included."""
        heatmap = {"hotspots": []}
        result = extract_code_context(sample_repo, heatmap)
        assert "README.md" not in result

    def test_multiple_extensions(self, tmp_path: Path):
        """Files with various source extensions should all be included."""
        for ext, content in [
            ("main.py", "print('hi')"),
            ("app.js", "console.log('hi')"),
            ("server.ts", "export default {}"),
            ("main.go", "package main"),
        ]:
            (tmp_path / ext).write_text(content)

        heatmap = {"hotspots": []}
        result = extract_code_context(tmp_path, heatmap)
        assert "main.py" in result
        assert "app.js" in result
        assert "server.ts" in result
        assert "main.go" in result


# ---------------------------------------------------------------------------
# collect_file_inventory tests
# ---------------------------------------------------------------------------

class TestCollectFileInventory:
    """Tests for collect_file_inventory function."""

    def test_returns_relative_posix_paths(self, sample_repo: Path):
        """Inventory returns relative POSIX paths."""
        result = collect_file_inventory(sample_repo)
        assert isinstance(result, list)
        assert all(isinstance(p, str) for p in result)
        # Paths should be relative (no leading /)
        for p in result:
            assert not p.startswith("/")
            assert "\\" not in p  # POSIX style

    def test_includes_source_files(self, sample_repo: Path):
        """Inventory includes all source files from the repo."""
        result = collect_file_inventory(sample_repo)
        assert "src/app.py" in result
        assert "src/utils.py" in result
        assert "lib/core.py" in result

    def test_excludes_non_source_files(self, sample_repo: Path):
        """Inventory excludes non-source files like README.md."""
        result = collect_file_inventory(sample_repo)
        assert "README.md" not in result

    def test_skips_excluded_directories(self, sample_repo: Path):
        """Inventory skips __pycache__, .git, node_modules, etc."""
        result = collect_file_inventory(sample_repo)
        for p in result:
            assert "__pycache__" not in p
            assert ".git" not in p
            assert "node_modules" not in p

    def test_caps_at_max_files(self, tmp_path: Path):
        """Inventory is capped at max_files entries."""
        # Create 300 source files
        src = tmp_path / "src"
        src.mkdir()
        for i in range(300):
            (src / f"file_{i:04d}.py").write_text(f"x = {i}\n")

        result = collect_file_inventory(tmp_path, max_files=200)
        assert len(result) == 200

    def test_under_cap_returns_all(self, sample_repo: Path):
        """When repo has fewer files than max_files, all are returned."""
        result = collect_file_inventory(sample_repo, max_files=200)
        # sample_repo has 3 source files
        assert len(result) == 3

    def test_empty_repo_returns_empty_list(self, tmp_path: Path):
        """Empty repo returns an empty inventory."""
        result = collect_file_inventory(tmp_path)
        assert result == []

    def test_default_max_files_is_200(self, tmp_path: Path):
        """Default max_files parameter is 200."""
        src = tmp_path / "src"
        src.mkdir()
        for i in range(250):
            (src / f"file_{i:04d}.py").write_text(f"x = {i}\n")

        result = collect_file_inventory(tmp_path)
        assert len(result) == 200
