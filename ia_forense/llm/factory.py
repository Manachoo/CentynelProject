"""Factory for creating LangChain chat model instances by provider."""

import importlib
from typing import Any

from langchain_core.callbacks import UsageMetadataCallbackHandler
from langchain_core.language_models.chat_models import BaseChatModel

from ia_forense.config import AuditConfig

PROVIDER_MAP: dict[str, dict[str, Any]] = {
    "openai": {
        "module": "langchain_openai",
        "class": "ChatOpenAI",
        "default_model": "gpt-4o",
    },
    "google": {
        "module": "langchain_google_genai",
        "class": "ChatGoogleGenerativeAI",
        "default_model": "gemini-2.5-pro",
    },
    "anthropic": {
        "module": "langchain_anthropic",
        "class": "ChatAnthropic",
        "default_model": "claude-sonnet-4-20250514",
    },
    "openrouter": {
        "module": "langchain_openai",
        "class": "ChatOpenAI",
        "default_model": "anthropic/claude-sonnet-4",
        "kwargs": {"base_url": "https://openrouter.ai/api/v1"},
    },
}


def create_llm(config: AuditConfig) -> BaseChatModel:
    """Create a LangChain chat model for the given provider configuration.

    Uses lazy imports so that only the selected provider package needs to be
    installed.  Falls back to the provider's default model when
    ``config.model`` is ``None``.

    Raises:
        ValueError: If the provider is not recognised.
        ImportError: If the provider's LangChain package is not installed.
    """
    if config.provider not in PROVIDER_MAP:
        raise ValueError(
            f"Unknown provider '{config.provider}'. "
            f"Supported providers: {', '.join(PROVIDER_MAP)}"
        )

    info = PROVIDER_MAP[config.provider]
    model_name = config.model or info["default_model"]

    try:
        mod = importlib.import_module(info["module"])
    except ImportError:
        raise ImportError(
            f"Provider package '{info['module']}' is not installed. "
            f"Install it with: pip install ia-forense[{config.provider}]"
        )

    chat_class = getattr(mod, info["class"])
    extra_kwargs = info.get("kwargs", {})
    return chat_class(model=model_name, api_key=config.api_key, **extra_kwargs)


def create_usage_handler() -> UsageMetadataCallbackHandler:
    """Create a token usage callback handler compatible with all OpenAI-style providers.

    ``UsageMetadataCallbackHandler`` reads ``AIMessage.usage_metadata`` from each
    LLM response, so it works with native OpenAI, OpenRouter, and any other
    OpenAI-compatible provider that returns a ``usage`` block in the response
    body. The handler accumulates totals across every call it is attached to
    via ``config={"callbacks": [handler]}``.

    Returns:
        A reusable ``UsageMetadataCallbackHandler`` instance. After all calls
        complete, read ``handler.usage_metadata`` (a dict keyed by model name)
        to obtain ``input_tokens`` / ``output_tokens`` / ``total_tokens``.
    """
    return UsageMetadataCallbackHandler()
