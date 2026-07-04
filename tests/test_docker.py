"""Validate Dockerfile and .dockerignore for the Graphify-based audit image.

Ensures the Docker image installs Graphify (pip package), git, and
ca-certificates on top of ``python:3.12-slim`` with the ``centynel``
entrypoint — as specified after the GitNexus → Graphify migration. Also
verifies .dockerignore keeps build context lean (no Node.js / GitNexus
artifacts).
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
    """Validate Dockerfile contains the Graphify integration layer."""

    def test_base_image_is_python_312_slim(self, dockerfile_content: str):
        """Dockerfile uses python:3.12-slim as base image."""
        assert "FROM python:3.12-slim" in dockerfile_content

    def test_graphify_pip_install(self, dockerfile_content: str):
        """Dockerfile installs graphify via pip with --no-cache-dir."""
        assert "pip install --no-cache-dir graphify" in dockerfile_content

    def test_pip_install_with_all_extras(self, dockerfile_content: str):
        """Dockerfile installs ia-forense with [all] extras (all LLM providers)."""
        assert 'pip install' in dockerfile_content
        assert "[all]" in dockerfile_content

    def test_editable_install(self, dockerfile_content: str):
        """Dockerfile installs ia-forense from the local package (editable)."""
        assert "-e" in dockerfile_content or "editable" in dockerfile_content.lower()

    def test_entrypoint_is_centynel(self, dockerfile_content: str):
        """Dockerfile ENTRYPOINT is centynel."""
        assert 'ENTRYPOINT ["centynel"]' in dockerfile_content

    def test_git_in_system_deps(self, dockerfile_content: str):
        """Dockerfile includes git in system deps (needed for repo cloning)."""
        assert "apt-get install" in dockerfile_content
        assert "git" in dockerfile_content

    def test_ca_certificates_in_system_deps(self, dockerfile_content: str):
        """Dockerfile includes ca-certificates in system deps (TLS verification)."""
        assert "ca-certificates" in dockerfile_content

    def test_no_gitnexus_anywhere(self, dockerfile_content: str):
        """Dockerfile must NOT reference gitnexus anywhere (migration complete)."""
        assert "gitnexus" not in dockerfile_content.lower()
        assert "GitNexus" not in dockerfile_content

    def test_no_npm_install_anywhere(self, dockerfile_content: str):
        """Dockerfile must NOT run npm install (no Node.js toolchain)."""
        assert "npm install" not in dockerfile_content
        assert "npm" not in dockerfile_content.lower()

    def test_no_nodejs_or_nodesource(self, dockerfile_content: str):
        """Dockerfile must NOT install nodejs or use nodesource setup."""
        dockerfile_lower = dockerfile_content.lower()
        assert "nodejs" not in dockerfile_lower
        assert "nodesource" not in dockerfile_lower
        assert "deb.nodesource.com" not in dockerfile_content

    def test_no_tier_build_args(self, dockerfile_content: str):
        """Dockerfile has no ARG for tier — single universal image."""
        assert "ARG TIER" not in dockerfile_content.upper()
        assert "ARG tier" not in dockerfile_content

    def test_apt_lists_cleaned(self, dockerfile_content: str):
        """Dockerfile cleans apt lists to reduce image size."""
        assert "rm -rf /var/lib/apt/lists/*" in dockerfile_content


class TestDockerignoreExclusions:
    """Validate .dockerignore excludes bloat from the build context."""

    def test_git_directory_excluded(self, dockerignore_content: str):
        """.git/ directory is excluded from build context."""
        assert ".git/" in dockerignore_content

    def test_tests_directory_excluded(self, dockerignore_content: str):
        """tests/ directory is excluded from production image."""
        assert "tests/" in dockerignore_content

    def test_node_modules_excluded(self, dockerignore_content: str):
        """node_modules/ directories are excluded."""
        assert "node_modules" in dockerignore_content