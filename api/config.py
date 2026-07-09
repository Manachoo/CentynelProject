"""FastAPI configuration — all settings from environment variables."""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Ignore unknown IA_* env vars so the web API Settings can coexist with the
    # ia-forense CLI's .env (e.g. IA_MODEL) without crashing on startup.
    model_config = {"env_prefix": "IA_", "env_file": ".env", "extra": "ignore"}

    # ── Database ──────────────────────────────────────────────────
    # Local Docker: postgresql://postgres:postgres@db:5432/ia_forense
    # Supabase cloud: postgresql://postgres.{ref}:{password}@aws-0-....pooler.supabase.com:6543/postgres
    database_url: str = ""

    # ── Supabase (for cloud — not needed for local Docker) ────────
    supabase_url: str = ""
    supabase_service_role_key: str = ""
    supabase_anon_key: str = ""

    # ── Celery ────────────────────────────────────────────────────
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/0"

    # ── Docker (ephemeral audit containers) ──────────────────────
    audit_image: str = "ia-forense:latest"
    audit_timeout_seconds: int = 600  # 10 min per audit

    # ── LLM ───────────────────────────────────────────────────────
    ia_provider: str = "google"
    ia_api_key: str = ""

    # ── Quota ─────────────────────────────────────────────────────
    free_tier_max_scans_per_month: int = 3
    free_tier_max_repo_size_mb: int = 100
    # Set QUOTA_ENABLED=false (IA_QUOTA_ENABLED) to skip monthly quota checks (MVP).
    quota_enabled: bool = True


settings = Settings()
