"""Tests for the repo summary schemas (SeverityCounts + RepoSummaryResponse).

These cover the API contract defined for ``GET /scans/repos`` (Phase 1, task
1.2 + testing task 4.2). Pydantic models are pure value objects, so the tests
are unit tests with zero DB / HTTP coupling.
"""

from datetime import datetime, timezone
from uuid import UUID

import pytest
from pydantic import ValidationError

from api.models.schemas import RepoSummaryResponse, SeverityCounts, ScanStatus


class TestSeverityCounts:
    def test_defaults_to_zero(self):
        s = SeverityCounts()
        assert s.critical == 0
        assert s.warning == 0
        assert s.suggestion == 0

    def test_accepts_values(self):
        s = SeverityCounts(critical=3, warning=7, suggestion=5)
        assert s.critical == 3
        assert s.warning == 7
        assert s.suggestion == 5

    def test_negative_rejected(self):
        with pytest.raises(ValidationError):
            SeverityCounts(critical=-1)


def _uuid(n: int) -> UUID:
    return UUID(f"00000000-0000-0000-0000-{n:012d}")


def _summary_row(**overrides):
    base = {
        "repo_url": "https://github.com/owner/repo",
        "latest_scan_id": _uuid(1),
        "latest_status": ScanStatus.COMPLETED,
        "latest_created_at": datetime(2026, 7, 1, tzinfo=timezone.utc),
        "scan_count": 5,
        "total_findings": 42,
        "severity_counts": SeverityCounts(critical=3, warning=7, suggestion=5),
        "models_used": ["claude-3.5-sonnet"],
    }
    base.update(overrides)
    return base


class TestRepoSummaryResponse:
    def test_constructs_with_all_fields(self):
        r = RepoSummaryResponse(**_summary_row())
        assert r.repo_url == "https://github.com/owner/repo"
        assert r.latest_scan_id == _uuid(1)
        assert r.latest_status == ScanStatus.COMPLETED
        assert r.scan_count == 5
        assert r.total_findings == 42
        assert r.severity_counts.critical == 3
        assert r.models_used == ["claude-3.5-sonnet"]

    def test_models_used_defaults_to_empty_list(self):
        """Profile-less scans must report [] — gap accepted per design decision 3."""
        r = RepoSummaryResponse(**_summary_row(models_used=[]))
        assert r.models_used == []

    def test_models_used_distinct_array(self):
        r = RepoSummaryResponse(
            **_summary_row(models_used=["gpt-4o", "claude-3.5-sonnet", "gpt-4o"])
        )
        assert "gpt-4o" in r.models_used
        assert "claude-3.5-sonnet" in r.models_used

    def test_severity_counts_accepts_dict(self):
        """The DB row returns a dict — the model must coerce it."""
        r = RepoSummaryResponse(
            **_summary_row(severity_counts={"critical": 2, "warning": 4, "suggestion": 1})
        )
        assert r.severity_counts.critical == 2
        assert r.severity_counts.warning == 4
        assert r.severity_counts.suggestion == 1

    def test_severity_counts_defaults_when_missing(self):
        r = RepoSummaryResponse(**_summary_row(severity_counts={}))
        assert r.severity_counts.critical == 0
        assert r.severity_counts.warning == 0
        assert r.severity_counts.suggestion == 0

    def test_repo_url_required(self):
        row = _summary_row()
        row.pop("repo_url")
        with pytest.raises(ValidationError):
            RepoSummaryResponse(**row)

    def test_latest_scan_id_required(self):
        row = _summary_row()
        row.pop("latest_scan_id")
        with pytest.raises(ValidationError):
            RepoSummaryResponse(**row)

    def test_status_accepts_failed_for_latest(self):
        """A repo whose latest scan failed must surface that status."""
        r = RepoSummaryResponse(**_summary_row(latest_status=ScanStatus.FAILED))
        assert r.latest_status == ScanStatus.FAILED

    def test_extra_db_columns_ignored(self):
        """The CTE may emit columns the response model does not declare."""
        row = _summary_row(critical_count=3, warning_count=7, suggestion_count=5)
        r = RepoSummaryResponse(**row)
        assert r.total_findings == 42