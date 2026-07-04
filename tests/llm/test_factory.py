"""Tests for ia_forense.llm.factory.create_llm."""

from unittest.mock import MagicMock, patch

import pytest

from ia_forense.config import AuditConfig
from ia_forense.llm.factory import PROVIDER_MAP, create_llm


def _make_config(**overrides: object) -> AuditConfig:
    """Build an AuditConfig with sensible defaults, overridable per field."""
    defaults = {
        "provider": "openai",
        "api_key": "test-key",
        "model": None,
        "sast_timeout": 60,
        "token_budget": 8000,
        "output": None,
    }
    defaults.update(overrides)
    return AuditConfig(**defaults)  # type: ignore[arg-type]


class TestProviderRouting:
    """Each provider should resolve to the correct LangChain class."""

    @pytest.mark.parametrize(
        "provider,expected_module,expected_class",
        [
            ("openai", "langchain_openai", "ChatOpenAI"),
            ("google", "langchain_google_genai", "ChatGoogleGenerativeAI"),
            ("anthropic", "langchain_anthropic", "ChatAnthropic"),
            ("openrouter", "langchain_openai", "ChatOpenAI"),
        ],
    )
    def test_provider_imports_correct_module(
        self, provider: str, expected_module: str, expected_class: str
    ):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock(name=expected_class)
        setattr(mock_mod, expected_class, mock_chat_cls)

        config = _make_config(provider=provider)

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod) as mock_import:
            create_llm(config)
            mock_import.assert_called_once_with(expected_module)

    def test_openai_default_model(self):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock()
        mock_mod.ChatOpenAI = mock_chat_cls

        config = _make_config(provider="openai", model=None)

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod):
            create_llm(config)
            mock_chat_cls.assert_called_once_with(model="gpt-4o", api_key="test-key")

    def test_google_default_model(self):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock()
        mock_mod.ChatGoogleGenerativeAI = mock_chat_cls

        config = _make_config(provider="google", model=None)

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod):
            create_llm(config)
            mock_chat_cls.assert_called_once_with(model="gemini-2.5-pro", api_key="test-key")

    def test_anthropic_default_model(self):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock()
        mock_mod.ChatAnthropic = mock_chat_cls

        config = _make_config(provider="anthropic", model=None)

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod):
            create_llm(config)
            mock_chat_cls.assert_called_once_with(model="claude-sonnet-4-20250514", api_key="test-key")

    def test_openrouter_default_model(self):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock()
        mock_mod.ChatOpenAI = mock_chat_cls

        config = _make_config(provider="openrouter", model=None)

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod):
            create_llm(config)
            mock_chat_cls.assert_called_once_with(
                model="anthropic/claude-sonnet-4",
                api_key="test-key",
                base_url="https://openrouter.ai/api/v1",
            )

    def test_custom_model_overrides_default(self):
        mock_mod = MagicMock()
        mock_chat_cls = MagicMock()
        mock_mod.ChatOpenAI = mock_chat_cls

        config = _make_config(provider="openai", model="gpt-4o-mini")

        with patch("ia_forense.llm.factory.importlib.import_module", return_value=mock_mod):
            create_llm(config)
            mock_chat_cls.assert_called_once_with(model="gpt-4o-mini", api_key="test-key")


class TestErrorHandling:
    """Verify clear error messages for misconfiguration."""

    def test_unknown_provider_raises_value_error(self):
        config = AuditConfig.__new__(AuditConfig)
        object.__setattr__(config, "provider", "azure")
        object.__setattr__(config, "api_key", "key")
        object.__setattr__(config, "model", None)

        with pytest.raises(ValueError, match="Unknown provider"):
            create_llm(config)

    def test_missing_provider_package_raises_import_error(self):
        config = _make_config(provider="openai")

        with patch(
            "ia_forense.llm.factory.importlib.import_module",
            side_effect=ImportError("No module named 'langchain_openai'"),
        ):
            with pytest.raises(ImportError, match="pip install ia-forense"):
                create_llm(config)


class TestProviderMap:
    """Verify the PROVIDER_MAP registry is complete and consistent."""

    def test_all_providers_have_required_keys(self):
        for provider, info in PROVIDER_MAP.items():
            assert "module" in info, f"{provider} missing 'module'"
            assert "class" in info, f"{provider} missing 'class'"
            assert "default_model" in info, f"{provider} missing 'default_model'"

    def test_provider_map_has_four_entries(self):
        assert len(PROVIDER_MAP) == 4
        assert set(PROVIDER_MAP.keys()) == {"openai", "google", "anthropic", "openrouter"}
