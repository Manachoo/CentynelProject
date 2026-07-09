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