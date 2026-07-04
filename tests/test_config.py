"""Tests for ia_forense.config.AuditConfig."""

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from ia_forense.config import AuditConfig


class TestDefaults:
    """Verify field defaults when no env vars or .env file are present."""

    def test_default_provider_is_openai(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig(_env_file=None)
        assert config.provider == "openai"

    def test_default_sast_timeout(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.sast_timeout == 60

    def test_default_token_budget(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.token_budget == 8000

    def test_default_model(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.model == "gemini-3.1-pro-preview"

    def test_default_output_is_none(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        config = AuditConfig()
        assert config.output is None


class TestEnvVarOverride:
    """Verify that IA_-prefixed env vars override defaults."""

    def test_provider_override(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_PROVIDER", "google")
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.provider == "google"

    def test_api_key_override(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_API_KEY", "my-secret-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.api_key == "my-secret-key"

    def test_model_override(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_MODEL", "gpt-4o-mini")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.model == "gpt-4o-mini"

    def test_numeric_overrides(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_SAST_TIMEOUT", "120")
        monkeypatch.setenv("IA_TOKEN_BUDGET", "16000")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.sast_timeout == 120
        assert config.token_budget == 16000


class TestDotEnvFile:
    """Verify that .env file values are loaded."""

    def test_loads_from_env_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        env_file = tmp_path / ".env"
        env_file.write_text("IA_PROVIDER=anthropic\nIA_API_KEY=file-key\n")

        # Clear env vars so the file values take effect
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        config = AuditConfig(_env_file=str(env_file))
        assert config.provider == "anthropic"
        assert config.api_key == "file-key"


class TestDockerDefaults:
    """Verify Docker-related field defaults."""

    def _clean_env(self, monkeypatch: pytest.MonkeyPatch):
        for key in (
            "IA_PROVIDER", "IA_API_KEY", "IA_MODEL",
            "IA_SAST_TIMEOUT", "IA_TOKEN_BUDGET", "IA_OUTPUT",
            "IA_DOCKER_IMAGE", "IA_DOCKER_MEM_LIMIT", "IA_DOCKER_TIMEOUT",
            "IA_DOCKER_CPU_PERIOD", "IA_DOCKER_CPU_QUOTA",
        ):
            monkeypatch.delenv(key, raising=False)

    def test_default_docker_image(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        config = AuditConfig()
        assert config.docker_image == "ia-forense:latest"

    def test_default_docker_mem_limit(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        config = AuditConfig()
        assert config.docker_mem_limit == "2g"

    def test_default_docker_timeout(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        config = AuditConfig()
        assert config.docker_timeout == 600

    def test_default_docker_cpu_period(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        config = AuditConfig()
        assert config.docker_cpu_period == 100_000

    def test_default_docker_cpu_quota(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        config = AuditConfig()
        assert config.docker_cpu_quota == 200_000


class TestDockerEnvOverrides:
    """Verify IA_DOCKER_* env vars override Docker defaults."""

    def _clean_env(self, monkeypatch: pytest.MonkeyPatch):
        for key in (
            "IA_PROVIDER", "IA_API_KEY", "IA_MODEL",
            "IA_SAST_TIMEOUT", "IA_TOKEN_BUDGET", "IA_OUTPUT",
            "IA_DOCKER_IMAGE", "IA_DOCKER_MEM_LIMIT", "IA_DOCKER_TIMEOUT",
            "IA_DOCKER_CPU_PERIOD", "IA_DOCKER_CPU_QUOTA",
        ):
            monkeypatch.delenv(key, raising=False)

    def test_docker_image_override(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_DOCKER_IMAGE", "my-registry/ia-forense:v2")
        config = AuditConfig()
        assert config.docker_image == "my-registry/ia-forense:v2"

    def test_docker_mem_limit_override(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_DOCKER_MEM_LIMIT", "4g")
        config = AuditConfig()
        assert config.docker_mem_limit == "4g"

    def test_docker_timeout_override(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_DOCKER_TIMEOUT", "900")
        config = AuditConfig()
        assert config.docker_timeout == 900

    def test_docker_cpu_period_override(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_DOCKER_CPU_PERIOD", "50000")
        config = AuditConfig()
        assert config.docker_cpu_period == 50_000

    def test_docker_cpu_quota_override(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_DOCKER_CPU_QUOTA", "400000")
        config = AuditConfig()
        assert config.docker_cpu_quota == 400_000


class TestValidation:
    """Verify Pydantic validation behaviour."""

    def test_invalid_provider_raises(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_PROVIDER", "azure")
        monkeypatch.setenv("IA_API_KEY", "key")
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_IMAGE", raising=False)
        monkeypatch.delenv("IA_DOCKER_MEM_LIMIT", raising=False)
        monkeypatch.delenv("IA_DOCKER_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_PERIOD", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_QUOTA", raising=False)
        with pytest.raises(ValidationError):
            AuditConfig()

    def test_all_valid_providers(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_DOCKER_IMAGE", raising=False)
        monkeypatch.delenv("IA_DOCKER_MEM_LIMIT", raising=False)
        monkeypatch.delenv("IA_DOCKER_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_PERIOD", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_QUOTA", raising=False)
        for provider in ("openai", "google", "anthropic"):
            monkeypatch.setenv("IA_PROVIDER", provider)
            config = AuditConfig()
            assert config.provider == provider
