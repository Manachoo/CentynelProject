"""Scan endpoints — submit, status, results, download.

Works in two modes:
- Local Docker: direct psycopg2 connection
- Supabase cloud: supabase-py client (when SUPABASE_URL is set)
"""

import json
import logging
from uuid import UUID

import psycopg2
import psycopg2.extras
from fastapi import APIRouter, Depends, HTTPException, Response

from api.config import settings
from api.dependencies import get_current_user
from api.models.schemas import (
    ScanDetailResponse,
    ScanResponse,
    ScanSubmitRequest,
    ScanSubmitResponse,
)
from api.services import quota_service, scan_service
from api.services.fingerprints import compute_scan_diff
from api.services.markdown_report import render_findings_markdown

logger = logging.getLogger(__name__)

psycopg2.extras.register_uuid()

router = APIRouter(prefix="/scans", tags=["scans"])


def _get_conn():
    """Get a database connection for the current request."""
    return psycopg2.connect(settings.database_url)


def _fingerprints_list(raw):
    """Normalize the stored finding_fingerprints column to a list.

    With psycopg2's default JSONB handling the value comes back as a raw JSON
    string; with a registered JSONB loader it is a parsed list. Either way the
    diff util wants a list.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return []
    return raw or []


@router.post("/", response_model=ScanSubmitResponse, status_code=202)
async def submit_scan(
    body: ScanSubmitRequest,
    user: dict = Depends(get_current_user),
):
    """Submit a repository for security audit.

    The repo is cloned, analyzed, and destroyed in an ephemeral container.
    Only the structured findings report is persisted — zero source code stored.
    """
    user_id = user["id"]

    # Enforce quota before queuing
    conn = _get_conn()
    try:
        await quota_service.check_monthly_quota(user_id, conn)
    finally:
        conn.close()

    scan_id = await scan_service.create_scan(
        user_id=user_id,
        repo_url=body.repo_url,
        github_token=body.github_token,
        api_key=body.api_key,
        provider=body.provider,
        model_name=body.model_name,
        use_graphify=body.use_graphify,
        config_profile_id=body.config_profile_id,
    )

    return ScanSubmitResponse(message="Scan queued", scan_id=scan_id)


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(
    scan_id: UUID,
    user: dict = Depends(get_current_user),
):
    """Get full scan details including findings JSON."""
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM scans WHERE id = %s AND user_id = %s",
                (scan_id, user["id"]),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanDetailResponse(**row)


@router.get("/", response_model=list[ScanResponse])
async def list_scans(
    user: dict = Depends(get_current_user),
):
    """List all scans for the authenticated user, newest first."""
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM scans WHERE user_id = %s ORDER BY created_at DESC LIMIT 50",
                (user["id"],),
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    return [ScanResponse(**row) for row in rows]


@router.get("/{scan_id}/download")
async def download_report(
    scan_id: UUID,
    format: str = "json",
    user: dict = Depends(get_current_user),
):
    """Download the audit report in the requested format."""
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT findings, summary, status FROM scans WHERE id = %s AND user_id = %s",
                (scan_id, user["id"]),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row["status"] != "completed":
        raise HTTPException(status_code=400, detail="Scan not yet completed")

    findings = row["findings"]
    summary = row.get("summary")
    if format == "json":
        return findings

    if format == "markdown":
        markdown = render_findings_markdown(findings, summary)
        return Response(content=markdown, media_type="text/markdown")

    raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")


@router.get("/{scan_id}/diff")
async def diff_scan(
    scan_id: UUID,
    compare: UUID,
    user: dict = Depends(get_current_user),
):
    """Diff two scans by their finding fingerprints.

    ``scan_id`` is the newer scan, ``compare`` the older baseline. Returns the
    ``new`` (introduced), ``resolved`` (gone), and ``persisted`` (unchanged)
    finding buckets. The comparison is driven by fingerprints so line-number
    churn or severity tweaks do NOT create false deltas.
    """
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """SELECT id, finding_fingerprints FROM scans
                   WHERE id IN (%s, %s) AND user_id = %s""",
                (scan_id, compare, user["id"]),
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    by_id = {str(r["id"]): r for r in rows}
    newer = by_id.get(str(scan_id))
    older = by_id.get(str(compare))
    if not newer or not older:
        raise HTTPException(status_code=404, detail="Scan not found")

    return compute_scan_diff(
        _fingerprints_list(newer["finding_fingerprints"]),
        _fingerprints_list(older["finding_fingerprints"]),
    )
