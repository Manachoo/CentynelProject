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
        config = AuditConfig()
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

    def test_default_model_is_none(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        config = AuditConfig()
        assert config.model is None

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


class TestValidation:
    """Verify Pydantic validation behaviour."""

    def test_invalid_provider_raises(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_PROVIDER", "azure")
        monkeypatch.setenv("IA_API_KEY", "key")
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        with pytest.raises(ValidationError):
            AuditConfig()

    def test_all_valid_providers(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        monkeypatch.delenv("IA_API_KEY", raising=False)
        for provider in ("openai", "google", "anthropic"):
            monkeypatch.setenv("IA_PROVIDER", provider)
            config = AuditConfig()
            assert config.provider == provider
