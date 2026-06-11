"""FastAPI configuration — all settings from environment variables."""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    model_config = {"env_prefix": "IA_", "env_file": ".env"}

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


settings = Settings()
