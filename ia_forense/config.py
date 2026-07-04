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

    provider: Literal["openai", "google", "anthropic", "openrouter"] = "openai"
    api_key: str = ""
    model: Optional[str] = None
    sast_timeout: int = 60
    token_budget: int = 8000
    output: Optional[str] = None
    use_graphify: bool = False

    # Docker runner settings
    docker_image: str = "ia-forense:latest"
    docker_mem_limit: str = "2g"
    docker_timeout: int = 600
    docker_cpu_period: int = 100_000
    docker_cpu_quota: int = 200_000
    docker_log_dir: str = ".centynel/logs"
    report_dir: str = ".centynel/reports"

    @classmethod
    def from_centynel_config(cls) -> "AuditConfig":
        """Build an ``AuditConfig`` from ``.centynel/config.env``.

        Reads the Centynel local config file and falls back to environment
        variables / ``.env`` for any value that is absent from it. Returns a
        fresh default ``AuditConfig`` when no Centynel config file exists.

        Returns:
            An ``AuditConfig`` populated with provider/model/api_key from
            ``.centynel/config.env`` when available, otherwise from the normal
            ``IA_``-prefixed environment variables.
        """
        # Start from environment/.env (the default behaviour).
        config = cls()

        # Imported lazily to avoid a circular import at module load time
        # (centynel_config is a thin stdlib-only module, but keeping the
        # import local preserves a clean dependency graph).
        from ia_forense.centynel_config import load_centynel_config

        centynel = load_centynel_config()
        if "provider" in centynel and centynel["provider"]:
            config.provider = centynel["provider"]  # type: ignore[assignment]
        if "model" in centynel and centynel["model"]:
            config.model = centynel["model"]
        if "api_key" in centynel and centynel["api_key"]:
            config.api_key = centynel["api_key"]

        return config
