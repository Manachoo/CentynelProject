"""Configuration for IA Forense using Pydantic BaseSettings."""

from typing import Literal, Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class AuditConfig(BaseSettings):
    """Audit configuration loaded from environment variables or .env file.

    Environment variables use the ``IA_`` prefix (e.g. ``IA_PROVIDER``).
    """

    model_config = SettingsConfigDict(
        env_prefix="IA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    provider: Literal["openai", "google", "anthropic"] = "openai"
    api_key: str = ""
    model: Optional[str] = None
    sast_timeout: int = 60
    token_budget: int = 8000
    output: Optional[str] = None
