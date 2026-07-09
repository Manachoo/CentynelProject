"""Tests for api.models.schemas — web-platform extended request/response models."""

from uuid import UUID

import pytest
from pydantic import ValidationError

from api.models.schemas import ScanResponse, ScanSubmitRequest


VALID_PROVIDERS = ["openrouter", "openai", "anthropic", "google"]


def _valid_payload(**overrides):
    base = {"repo_url": "https://github.com/owner/repo"}
    base.update(overrides)
    return base


# ── ScanSubmitRequest ────────────────────────────────────────────────────────


class TestScanSubmitRequestDefaults:
    def test_use_graphify_defaults_false(self):
        req = ScanSubmitRequest(**_valid_payload(api_key="k"))
        assert req.use_graphify is False

    def test_config_profile_id_defaults_none(self):
        req = ScanSubmitRequest(**_valid_payload(api_key="k"))
        assert req.config_profile_id is None

    def test_api_key_is_optional(self):
        """Old requests made api_key required; now it must fall back to env."""
        req = ScanSubmitRequest(**_valid_payload())
        assert req.api_key is None

    def test_provider_defaults_openrouter(self):
        req = ScanSubmitRequest(**_valid_payload())
        assert req.provider == "openrouter"

    def test_model_defaults_none(self):
        req = ScanSubmitRequest(**_valid_payload())
        assert req.model_name is None


class TestScanSubmitRequestBackwardCompat:
    def test_old_request_without_new_fields_still_works(self):
        """Legacy payload: only repo_url + api_key + provider (+model_name)."""
        legacy = {
            "repo_url": "https://github.com/owner/repo",
            "api_key": "sk-abc",
            "provider": "openrouter",
            "model_name": "anthropic/claude-3.5-sonnet",
        }
        req = ScanSubmitRequest(**legacy)
        assert req.repo_url == legacy["repo_url"]
        assert req.api_key == "sk-abc"
        assert req.provider == "openrouter"
        assert req.model_name == "anthropic/claude-3.5-sonnet"
        assert req.use_graphify is False
        assert req.config_profile_id is None

    def test_providing_model_alias_populates_model_name(self):
        req = ScanSubmitRequest(**_valid_payload(model="gpt-4o"))
        assert req.model_name == "gpt-4o"

    def test_providing_model_name_still_populates_model_name(self):
        req = ScanSubmitRequest(**_valid_payload(model_name="gemini-1.5-pro"))
        assert req.model_name == "gemini-1.5-pro"


class TestScanSubmitRequestNewFields:
    def test_use_graphify_true(self):
        req = ScanSubmitRequest(**_valid_payload(use_graphify=True))
        assert req.use_graphify is True

    def test_config_profile_id_accepts_uuid_string(self):
        uid = "11111111-1111-1111-1111-111111111111"
        req = ScanSubmitRequest(**_valid_payload(config_profile_id=uid))
        assert req.config_profile_id == UUID(uid)

    def test_repo_url_is_still_required(self):
        with pytest.raises(ValidationError):
            ScanSubmitRequest()


class TestScanSubmitRequestProviderValidation:
    @pytest.mark.parametrize("provider", VALID_PROVIDERS)
    def test_valid_providers_accepted(self, provider):
        req = ScanSubmitRequest(**_valid_payload(provider=provider))
        assert req.provider == provider

    def test_invalid_provider_rejected(self):
        with pytest.raises(ValidationError):
            ScanSubmitRequest(**_valid_payload(provider="bedrock"))

    def test_provider_case_variants_are_normalized(self):
        # Consistent with AuditFinding._normalize_category: inputs are lower-cased.
        req = ScanSubmitRequest(**_valid_payload(provider="OpenAI"))
        assert req.provider == "openai"


# ── ScanResponse ─────────────────────────────────────────────────────────────


def _scan_row(**overrides):
    base = {
        "id": UUID("00000000-0000-0000-0000-000000000002"),
        "repo_url": "https://github.com/juice-shop/juice-shop",
        "commit_hash": "abc123",
        "status": "completed",
        "summary": {"total": 3, "by_severity": {"critical": 1}},
        "use_graphify": False,
        "findings": {
            "findings": [
                {"issue_title": "a"},
                {"issue_title": "b"},
                {"issue_title": "c"},
            ]
        },
        "created_at": "2026-01-01T00:00:00+00:00",
        "completed_at": None,
    }
    base.update(overrides)
    return base


class TestScanResponseNewFields:
    def test_use_graphify_field_present(self):
        resp = ScanResponse(**_scan_row(use_graphify=True))
        assert resp.use_graphify is True

    def test_sast_summary_reflects_summary(self):
        row = _scan_row(summary={"total": 5})
        resp = ScanResponse(**row)
        assert resp.sast_summary == {"total": 5}

    def test_findings_count_computed_from_findings(self):
        resp = ScanResponse(**_scan_row())
        assert resp.findings_count == 3

    def test_findings_count_zero_when_no_findings(self):
        row = _scan_row(findings=None)
        resp = ScanResponse(**row)
        assert resp.findings_count == 0

    def test_extra_db_columns_are_ignored(self):
        """SELECT * returns columns the response model does not declare."""
        row = _scan_row(config_profile_id=UUID("11111111-1111-1111-1111-111111111111"))
        # must not raise — extra keys are ignored
        resp = ScanResponse(**row)
        assert resp.findings_count == 3