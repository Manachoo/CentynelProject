"""FastAPI request/response schemas — separate from ia_forense domain models."""

from datetime import datetime
from enum import Enum
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# ── Request Schemas ──────────────────────────────────────────────

class ScanSubmitRequest(BaseModel):
    repo_url: str = Field(..., examples=["https://github.com/user/repo"])
    github_token: Optional[str] = Field(
        None,
        description="Personal access token for private repos. Never stored.",
    )
    api_key: str = Field(..., description="API Key for the selected LLM provider.")
    provider: str = Field(default="openrouter", description="LLM Provider (openrouter, openai, anthropic, google).")
    model_name: Optional[str] = Field(None, description="Specific model to use (e.g., anthropic/claude-3.5-sonnet).")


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


class ScanDetailResponse(ScanResponse):
    findings: Optional[dict] = None  # full FindingsList as JSON


class ScanSubmitResponse(BaseModel):
    message: str
    scan_id: UUID


class WebhookResponse(BaseModel):
    message: str
    scan_id: UUID
