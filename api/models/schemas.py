"""FastAPI request/response schemas — separate from ia_forense domain models."""

from datetime import datetime
from enum import Enum
from typing import Optional
from uuid import UUID

from pydantic import AliasChoices, BaseModel, Field, computed_field, field_validator


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# Providers supported by the audit container (see api/tasks/audit_task.py).
# Used to validate request/profile provider values.
VALID_PROVIDERS = ("openrouter", "openai", "anthropic", "google")


# ── Request Schemas ──────────────────────────────────────────────

class ScanSubmitRequest(BaseModel):
    repo_url: str = Field(..., examples=["https://github.com/user/repo"])
    github_token: Optional[str] = Field(
        None,
        description="Personal access token for private repos. Never stored.",
    )
    api_key: Optional[str] = Field(
        None,
        description="API Key for the selected LLM provider. Falls back to IA_API_KEY env var when omitted.",
    )
    provider: Optional[str] = Field(
        default="openrouter",
        description="LLM Provider (openrouter, openai, anthropic, google).",
    )
    # Accept both legacy `model_name` and the shorter `model` JSON key.
    model_name: Optional[str] = Field(
        None,
        validation_alias=AliasChoices("model_name", "model"),
        description="Specific model to use (e.g., anthropic/claude-3.5-sonnet).",
    )
    use_graphify: bool = Field(
        default=False,
        description="Toggle Graphify code-graph indexing for the audit.",
    )
    config_profile_id: Optional[UUID] = Field(
        None,
        description="Saved config profile id. Profile values override request values.",
    )

    @field_validator("provider")
    @classmethod
    def _validate_provider(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return "openrouter"
        v = v.strip().lower()
        if v not in VALID_PROVIDERS:
            raise ValueError(
                f"provider must be one of {list(VALID_PROVIDERS)}, got {v!r}"
            )
        return v


class WebhookPayload(BaseModel):
    """GitHub push webhook — subset of fields we care about."""
    repository: dict
    after: str  # commit hash


# ── Response Schemas ─────────────────────────────────────────────

class ScanResponse(BaseModel):
    id: UUID
    repo_url: str
    commit_hash: Optional[str]
    status: ScanStatus
    summary: Optional[dict] = None  # severity counts, blast radius breakdown
    created_at: datetime
    completed_at: Optional[datetime] = None
    use_graphify: bool = False
    findings: Optional[dict] = None  # full FindingsList as JSON

    @computed_field
    @property
    def sast_summary(self) -> Optional[dict]:
        """Alias view over the existing `summary` JSONB column."""
        return self.summary

    @computed_field
    @property
    def findings_count(self) -> int:
        if self.findings and isinstance(self.findings, dict):
            found = self.findings.get("findings")
            if isinstance(found, list):
                return len(found)
        return 0

    @computed_field
    @property
    def diagnostics(self) -> Optional[list]:
        """Per-agent LLM diagnostics, read from the existing ``findings`` JSONB.

        Rides inside ``scans.findings["diagnostics"]`` (alongside the
        ``findings`` list), so no DB migration is needed. Legacy scans without
        the key read back as ``None`` — the UI hides the section. SDD change
        ``llm-finding-gap`` (design decision #5).
        """
        if self.findings and isinstance(self.findings, dict):
            diag = self.findings.get("diagnostics")
            if isinstance(diag, list):
                return diag
        return None


class ScanDetailResponse(ScanResponse):
    pass  # inherits findings (now on the base model)


class ScanSubmitResponse(BaseModel):
    message: str
    scan_id: UUID


class WebhookResponse(BaseModel):
    message: str
    scan_id: UUID


# ── Config Profile Schemas ───────────────────────────────────────

class ConfigProfileBase(BaseModel):
    """Shared fields for a scan config profile."""

    name: str = Field(..., description="Human label for the profile.")
    repo_url: str = Field(..., examples=["https://github.com/owner/repo"])
    provider: Optional[str] = Field(
        default="openrouter",
        description="LLM provider (openrouter, openai, anthropic, google).",
    )
    model: Optional[str] = Field(
        None,
        description="Specific model identifier (e.g. claude-3.5-sonnet).",
    )
    use_graphify: bool = Field(
        default=False,
        description="Enable Graphify code-graph indexing for audits.",
    )
    api_key: Optional[str] = Field(
        None,
        description="Provider API key. Stored as plaintext in the MVP.",
    )

    @field_validator("provider")
    @classmethod
    def _validate_provider(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return "openrouter"
        v = v.strip().lower()
        if v not in VALID_PROVIDERS:
            raise ValueError(
                f"provider must be one of {list(VALID_PROVIDERS)}, got {v!r}"
            )
        return v


class ConfigProfileCreate(ConfigProfileBase):
    pass


class ConfigProfileUpdate(BaseModel):
    """All fields optional so PUT can partially update a profile."""

    name: Optional[str] = None
    repo_url: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    use_graphify: Optional[bool] = None
    api_key: Optional[str] = None

    @field_validator("provider")
    @classmethod
    def _validate_provider(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip().lower()
        if v not in VALID_PROVIDERS:
            raise ValueError(
                f"provider must be one of {list(VALID_PROVIDERS)}, got {v!r}"
            )
        return v


class ConfigProfileResponse(BaseModel):
    id: UUID
    user_id: str
    name: str
    repo_url: str
    provider: Optional[str] = None
    model: Optional[str] = None
    use_graphify: bool = False
    api_key: Optional[str] = None
    created_at: datetime
    updated_at: datetime


# ── Repo Summary Schemas ─────────────────────────────────────────

class SeverityCounts(BaseModel):
    """Aggregated severity breakdown across all scans for a single repo."""

    critical: int = 0
    warning: int = 0
    suggestion: int = 0

    @field_validator("critical", "warning", "suggestion")
    @classmethod
    def _non_negative(cls, v: int) -> int:
        if v < 0:
            raise ValueError("severity counts must be non-negative")
        return v


class RepoSummaryResponse(BaseModel):
    """One row per distinct repo_url for ``GET /scans/repos``.

    Aggregated at the DB level via CTEs — never includes the full findings
    JSONB. ``models_used`` is sourced from ``scan_configs.model`` via LEFT JOIN;
    repos scanned without a config profile report an empty list (design
    decision 3 — accepted gap, follow-up to persist ``model_name`` per scan).
    """

    model_config = {"extra": "ignore"}

    repo_url: str
    latest_scan_id: UUID
    latest_status: ScanStatus
    latest_created_at: datetime
    scan_count: int
    total_findings: int
    severity_counts: SeverityCounts = SeverityCounts()
    models_used: list[str] = Field(default_factory=list)
