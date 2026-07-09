"""Finding fingerprints — stable identifiers for scan-to-scan diffing.

Contract (web-platform spec):

    fingerprint = sha256(category + "|" + file_path + "|" + issue_title.lower().strip())

Identical fingerprints between two scans mean the same finding persists;
fingerprints present only in the newer scan are "new", only in the older are
"resolved". The util is shared by ``audit_task`` (storage) and the diff
endpoint (comparison) so the two never drift apart.
"""

from __future__ import annotations

import hashlib
from typing import Any


def compute_finding_fingerprint(finding: dict[str, Any]) -> str:
    """Return the sha256 fingerprint of a single finding dict.

    Fields are read defensively: missing values collapse to empty strings so a
    partial finding still yields a stable hash instead of raising.
    """
    category = str(finding.get("category") or "")
    file_path = str(finding.get("file_path") or "")
    issue_title = str(finding.get("issue_title") or "").lower().strip()
    canonical = f"{category}|{file_path}|{issue_title}"
    return hashlib.sha256(canonical.encode()).hexdigest()


def build_fingerprint_index(findings_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Build a list of ``{fingerprint, finding}`` entries for a FindingsList JSON.

    The returned structure is what ``audit_task`` persists in the
    ``searches.finding_fingerprints`` JSONB column and what the diff endpoint
    consumes. Returns ``[]`` when the findings list is missing/empty.
    """
    findings = findings_json.get("findings") if isinstance(findings_json, dict) else None
    if not findings or not isinstance(findings, list):
        return []
    return [
        {"fingerprint": compute_finding_fingerprint(f), "finding": f}
        for f in findings
        if isinstance(f, dict)
    ]


def compute_scan_diff(
    newer_index: list[dict[str, Any]] | None,
    older_index: list[dict[str, Any]] | None,
) -> dict[str, list[dict[str, Any]]]:
    """Diff two fingerprint indexes (newer vs older) into finding buckets.

    Returns ``{"new", "resolved", "persisted"}`` where each value is a list of
    the ``finding`` dicts:

    - ``new``       — in the newer scan only (introduced since the older scan)
    - ``resolved``  — in the older scan only (gone in the newer scan)
    - ``persisted``— in both (identical fingerprint = same finding)

    The diff is driven entirely by fingerprints, so line-number churn or
    severity tweaks between scans do NOT create false deltas.
    """
    newer = newer_index or []
    older = older_index or []

    newer_by_fp = {e["fingerprint"]: e["finding"] for e in newer if "fingerprint" in e}
    older_by_fp = {e["fingerprint"]: e["finding"] for e in older if "fingerprint" in e}

    newer_fps = set(newer_by_fp)
    older_fps = set(older_by_fp)

    return {
        "new": [newer_by_fp[fp] for fp in newer_fps - older_fps],
        "resolved": [older_by_fp[fp] for fp in older_fps - newer_fps],
        "persisted": [newer_by_fp[fp] for fp in newer_fps & older_fps],
    }