"""Validate Dockerfile and .dockerignore for GitNexus integration.

Ensures the Docker image includes Node.js 22, gitnexus@1.6.5, and the
correct base image / entrypoint as specified in the GitNexus integration
design doc. Also verifies .dockerignore excludes the vendored GitNexus
directory to keep build context lean.
"""

from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = PROJECT_ROOT / "Dockerfile"
DOCKERIGNORE = PROJECT_ROOT / ".dockerignore"


@pytest.fixture()
def dockerfile_content() -> str:
    """Read the project Dockerfile."""
    assert DOCKERFILE.exists(), f"Dockerfile not found at {DOCKERFILE}"
    return DOCKERFILE.read_text(encoding="utf-8")


@pytest.fixture()
def dockerignore_content() -> str:
    """Read the project .dockerignore."""
    assert DOCKERIGNORE.exists(), f".dockerignore not found at {DOCKERIGNORE}"
    return DOCKERIGNORE.read_text(encoding="utf-8")


class TestDockerfileStructure:
    """Validate Dockerfile contains required GitNexus integration layers."""

    def test_base_image_is_python_312_slim(self, dockerfile_content: str):
        """Dockerfile uses python:3.12-slim as base image."""
        assert "FROM python:3.12-slim" in dockerfile_content

    def test_nodesource_setup_for_nodejs_22(self, dockerfile_content: str):
        """Dockerfile installs Node.js 22 via NodeSource setup script."""
        assert "deb.nodesource.com/setup_22" in dockerfile_content

    def test_nodejs_installed(self, dockerfile_content: str):
        """Dockerfile installs the nodejs package via apt-get."""
        assert "apt-get install" in dockerfile_content
        assert "nodejs" in dockerfile_content

    def test_gitnexus_global_install(self, dockerfile_content: str):
        """Dockerfile installs gitnexus@1.6.5 globally via npm."""
        assert "npm install -g gitnexus@1.6.5" in dockerfile_content

    def test_pip_install_with_all_extras(self, dockerfile_content: str):
        """Dockerfile installs ia-forense with [all] extras (all LLM providers)."""
        assert "[all]" in dockerfile_content

    def test_entrypoint_is_ia_forense(self, dockerfile_content: str):
        """Dockerfile ENTRYPOINT is ia-forense."""
        assert 'ENTRYPOINT ["ia-forense"]' in dockerfile_content

    def test_curl_in_system_deps(self, dockerfile_content: str):
        """Dockerfile includes curl in system deps (needed for NodeSource)."""
        assert "curl" in dockerfile_content

    def test_git_in_system_deps(self, dockerfile_content: str):
        """Dockerfile includes git in system deps (needed for repo cloning)."""
        assert "git" in dockerfile_content

    def test_no_tier_build_args(self, dockerfile_content: str):
        """Dockerfile has no ARG for tier — single universal image."""
        assert "ARG TIER" not in dockerfile_content.upper()
        assert "ARG tier" not in dockerfile_content

    def test_apt_lists_cleaned(self, dockerfile_content: str):
        """Dockerfile cleans apt lists to reduce image size."""
        assert "rm -rf /var/lib/apt/lists/*" in dockerfile_content


class TestDockerignoreExclusions:
    """Validate .dockerignore excludes GitNexus vendored copy and other bloat."""

    def test_gitnexus_directory_excluded(self, dockerignore_content: str):
        """GitNexus/ vendored copy is excluded from build context."""
        assert "GitNexus/" in dockerignore_content

    def test_git_directory_excluded(self, dockerignore_content: str):
        """.git/ directory is excluded from build context."""
        assert ".git/" in dockerignore_content

    def test_tests_directory_excluded(self, dockerignore_content: str):
        """tests/ directory is excluded from production image."""
        assert "tests/" in dockerignore_content

    def test_node_modules_excluded(self, dockerignore_content: str):
        """node_modules/ directories are excluded."""
        assert "node_modules" in dockerignore_content
