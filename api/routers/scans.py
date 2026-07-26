"""Scan endpoints — submit, status, results, download.

Works in two modes:
- Local Docker: direct psycopg2 connection
- Supabase cloud: supabase-py client (when SUPABASE_URL is set)
"""

import json
import logging
from typing import Optional
from uuid import UUID

import psycopg2
import psycopg2.extras
from fastapi import APIRouter, Depends, HTTPException, Response

from api.config import settings
from api.dependencies import get_current_user
from api.models.schemas import (
    RepoSummaryResponse,
    ScanDetailResponse,
    ScanResponse,
    ScanSubmitRequest,
    ScanSubmitResponse,
    SeverityCounts,
)
from api.services import quota_service, scan_service
from api.services.fingerprints import compute_scan_diff
from api.services.markdown_report import render_findings_markdown
from api.services.pdf_report import render_findings_pdf

logger = logging.getLogger(__name__)

psycopg2.extras.register_uuid()

router = APIRouter(prefix="/scans", tags=["scans"])


# ── Repo summary query ─────────────────────────────────────────────────────
# Single statement using three CTEs:
#   latest  — newest scan per repo (DISTINCT ON + ORDER BY created_at DESC)
#   agg     — per-repo aggregation of scan counts + severity totals from the
#             summary JSONB (never pulls the full findings JSONB payload)
#   models  — distinct model names sourced from scan_configs via LEFT JOIN
# All three CTEs bind the user_id, so the composite index
# idx_scans_user_repo_created (migration 003) serves every access path.
REPO_SUMMARY_SQL = """
WITH latest AS (
    SELECT DISTINCT ON (repo_url) id, repo_url, status, created_at
    FROM scans
    WHERE user_id = %s
    ORDER BY repo_url, created_at DESC
),
agg AS (
    SELECT repo_url,
           COUNT(*)                                                  AS scan_count,
           COALESCE(SUM(COALESCE((summary->>'total')::int, 0)), 0)   AS total_findings,
           COALESCE(SUM((summary->'by_severity'->>'critical')::int), 0)   AS critical_count,
           COALESCE(SUM((summary->'by_severity'->>'warning')::int), 0)    AS warning_count,
           COALESCE(SUM((summary->'by_severity'->>'suggestion')::int), 0) AS suggestion_count
    FROM scans
    WHERE user_id = %s
    GROUP BY repo_url
),
models AS (
    SELECT s.repo_url,
           COALESCE(array_agg(DISTINCT c.model) FILTER (WHERE c.model IS NOT NULL), '{}') AS models_used
    FROM scans s
    LEFT JOIN scan_configs c ON c.id = s.config_profile_id
    WHERE s.user_id = %s
    GROUP BY s.repo_url
)
SELECT l.repo_url, l.id, l.status, l.created_at,
       a.scan_count, a.total_findings,
       a.critical_count, a.warning_count, a.suggestion_count,
       m.models_used
FROM latest l
JOIN agg a USING (repo_url)
LEFT JOIN models m USING (repo_url)
ORDER BY l.created_at DESC;
"""


def _row_to_repo_summary(row: dict) -> RepoSummaryResponse:
    """Map a RealDictCursor row from REPO_SUMMARY_SQL to RepoSummaryResponse.

    The query columns (id, status, created_at, *_count) are renamed and nested
    into the response shape (latest_*, severity_counts). Pure function — no
    DB/HTTP side effects — so it is straightforward to unit-test in isolation.
    """
    return RepoSummaryResponse(
        repo_url=row["repo_url"],
        latest_scan_id=row["id"],
        latest_status=row["status"],
        latest_created_at=row["created_at"],
        scan_count=row["scan_count"],
        total_findings=row["total_findings"],
        severity_counts=SeverityCounts(
            critical=row["critical_count"],
            warning=row["warning_count"],
            suggestion=row["suggestion_count"],
        ),
        models_used=row.get("models_used") or [],
    )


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


@router.get("/repos", response_model=list[RepoSummaryResponse])
async def list_repo_summaries(
    user: dict = Depends(get_current_user),
):
    """Return one aggregated row per distinct repo_url for the user.

    Computes counts at the database level via CTEs — never pulls the full
    findings JSONB. Ordered by latest_created_at DESC. Models are sourced from
    scan_configs via LEFT JOIN; profile-less scans report an empty models list.
    """
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(REPO_SUMMARY_SQL, (user["id"], user["id"], user["id"]))
            rows = cur.fetchall()
    finally:
        conn.close()

    return [_row_to_repo_summary(r) for r in rows]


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
    repo_url: Optional[str] = None,
    user: dict = Depends(get_current_user),
):
    """List all scans for the authenticated user, newest first.

    Optional ``repo_url`` filters the listing to a single repository — used by
    the repo detail page to render the full scan timeline.
    """
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if repo_url:
                cur.execute(
                    """SELECT * FROM scans
                       WHERE user_id = %s AND repo_url = %s
                       ORDER BY created_at DESC LIMIT 50""",
                    (user["id"], repo_url),
                )
            else:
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
    summary: int = 0,
    user: dict = Depends(get_current_user),
):
    """Download the audit report in the requested format.

    Markdown outputs (Finding Output Unification, PR 3):

    - ``?format=markdown`` (default) serves the rich CLI report persisted as
      ``findings["markdown_report"]`` byte-for-byte — identical to
      ``centynel audit`` output. Scans persisted before that key existed fall
      back to the compact table renderer.
    - ``?format=markdown&summary=1`` always returns the compact table-format
      summary (``render_findings_markdown``), regardless of the persisted report.

    The ``summary`` query string has no effect on other formats.
    """
    conn = _get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """SELECT findings, summary, status, repo_url, created_at
                   FROM scans WHERE id = %s AND user_id = %s""",
                (scan_id, user["id"]),
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row["status"] != "completed":
        raise HTTPException(status_code=400, detail="Scan not completed")

    findings = row["findings"]
    summary_data = row.get("summary")
    if format == "json":
        return findings

    if format == "markdown":
        rich_md = findings.get("markdown_report") if isinstance(findings, dict) else None
        if summary:
            # Explicit compact table renderer (backward-compatible path).
            markdown = render_findings_markdown(findings, summary_data)
        elif rich_md:
            # Unify Markdown: serve the persisted rich CLI report byte-for-byte.
            markdown = rich_md
        else:
            # Legacy scans persisted without markdown_report: table fallback.
            markdown = render_findings_markdown(findings, summary_data)
        return Response(content=markdown, media_type="text/markdown")

    if format == "pdf":
        pdf_bytes = render_findings_pdf(
            findings,
            summary_data,
            repo_url=row.get("repo_url", ""),
            scan_date=row.get("created_at"),
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.pdf"},
        )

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
