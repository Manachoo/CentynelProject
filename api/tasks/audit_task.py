"""Ephemeral audit task — clone → analyze → destroy → save.

This is the core of the zero-data-retention guarantee:
1. Docker container clones the repo to an ephemeral filesystem
2. ia-forense runs the full audit pipeline
3. Structured findings (JSON only) are saved to the database
4. Container and all source code are destroyed (--rm flag)

In local Docker dev: worker spawns containers on the host Docker daemon
  via the mounted /var/run/docker.sock.
"""

import json
import logging
import subprocess
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras

from api.config import settings
from api.services.fingerprints import build_fingerprint_index
from api.tasks.celery_app import app

logger = logging.getLogger(__name__)


@app.task(bind=True, max_retries=2, default_retry_delay=60)
def run_audit(
    self,
    scan_id: str,
    repo_url: str,
    github_token: str | None = None,
    api_key: str | None = None,
    provider: str = "openrouter",
    model_name: str | None = None,
    use_graphify: bool = False,
    config_profile_id: str | None = None,
) -> dict:
    """Clone a repo, run the audit in an ephemeral Docker container, save results.

    The container is destroyed after the audit (--rm).
    Only the structured findings JSON is persisted — zero source code stored.
    """
    # Direct DB connection for worker (bypasses FastAPI dependency injection)
    conn = psycopg2.connect(settings.database_url)

    try:
        _update_status(conn, scan_id, "running")

        # 1. Spin up ephemeral Docker container
        findings = _run_audit_container(
            repo_url=repo_url,
            github_token=github_token,
            api_key=api_key,
            provider=provider,
            model_name=model_name,
            use_graphify=use_graphify,
        )

        # 2. Save structured findings (no source code stored)
        _save_findings(conn, scan_id, findings)

        # 3. Mark as completed
        _update_status(conn, scan_id, "completed")

        return {"scan_id": scan_id, "status": "completed"}

    except Exception as exc:
        # Persist the failure cause (timeout, nonzero exit, JSON parse error,
        # container error) then re-raise the original exception so the caller and
        # the task framework see the real exception type.
        logger.exception("Audit failed for scan %s: %s", scan_id, exc)
        _update_status(conn, scan_id, "failed", error_message=str(exc)[:500])
        raise

    finally:
        conn.close()


def _run_audit_container(
    repo_url: str,
    github_token: str | None,
    api_key: str | None,
    provider: str,
    model_name: str | None,
    use_graphify: bool = False,
) -> dict:
    """Run the audit inside an ephemeral Docker container.

    The container is destroyed on exit (--rm).
    Network access is needed for: git clone + LLM API calls.

    LLM/graphify configuration is passed to the container through IA_* env
    vars (IA_USE_GRAPHIFY, IA_PROVIDER, IA_MODEL, IA_API_KEY) read by
    ia-forense's own config layer.
    """
    cmd = [
        "docker", "run", "--rm",           # --rm = destroy container on exit
        "-e", f"IA_USE_GRAPHIFY={'true' if use_graphify else 'false'}",
        "-e", f"IA_PROVIDER={provider}",
    ]

    # Model is optional; when set, the container's ia-forense config picks it up.
    if model_name:
        cmd.extend(["-e", f"IA_MODEL={model_name}"])

    # Map our provider to the legacy IA_PROVIDER or the new OPENAI_API_KEY
    if provider == "openrouter":
        cmd.extend(["-e", "OPENAI_BASE_URL=https://openrouter.ai/api/v1"])
        if api_key:
            cmd.extend(["-e", f"OPENAI_API_KEY={api_key}"])
            # Fallback for old IA_API_KEY
            cmd.extend(["-e", f"IA_API_KEY={api_key}"])
        if model_name:
            cmd.extend(["-e", f"OPENAI_MODEL={model_name}"])
    else:
        if api_key:
            cmd.extend(["-e", f"IA_API_KEY={api_key}"])

    # Pass GitHub token for private repos (never stored, only in container env)
    if github_token:
        cmd.extend(["-e", f"GITHUB_TOKEN={github_token}"])

    cmd.extend([
        settings.audit_image,
        "audit", repo_url,
        "--format", "json",
    ])

    logger.info("Starting audit container for %s", repo_url)

    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=settings.audit_timeout_seconds,
    )

    # Stream stderr (agent logs, progress) to worker logs for real-time diagnostics.
    for line in result.stderr.splitlines():
        stripped = line.strip()
        if stripped:
            logger.info("[audit] %s", stripped)

    if result.returncode != 0:
        raise RuntimeError(f"Audit container failed with exit code {result.returncode}")

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.error("Failed to parse audit output as JSON")
        raise RuntimeError("Audit output is not valid JSON")


def _save_findings(conn, scan_id: str, findings: dict) -> None:
    """Persist the structured findings JSON, summary, and finding fingerprints.

    No source code stored. Fingerprints (sha256 of category|file_path|title)
    are stored in the ``finding_fingerprints`` JSONB column and consumed by the
    diff endpoint so storage and comparison never drift apart.

    Finding Output Unification (PR 3): the rich CLI Markdown report arrives from
    the audit container under the ``report`` key. It is renamed to the canonical
    ``markdown_report`` key here so ``/scans/{id}/download?format=markdown`` can
    serve byte-identical content to ``centynel audit`` without regenerating the
    report. Scans persisted before this change have no ``markdown_report`` and the
    endpoint falls back to the compact table renderer.
    """
    # Rename the rich report key emitted by the CLI to the canonical download key.
    # ``pop`` removes the redundant ``report`` (nothing reads it from the JSONB);
    # markdown_report is only set when a report exists, so report-less fixtures and
    # legacy shapes persist verbatim without a null ``markdown_report`` key.
    _rich_report = findings.pop("report", None)
    if _rich_report is not None and "markdown_report" not in findings:
        findings["markdown_report"] = _rich_report

    summary = _extract_summary(findings)
    fingerprints = build_fingerprint_index(findings)
    sql = (
        "UPDATE scans SET findings = %s, summary = %s, "
        f"finding_fingerprints = %s WHERE id = '{scan_id}'"
    )
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (json.dumps(findings), json.dumps(summary), json.dumps(fingerprints)),
        )
    conn.commit()


def _extract_summary(findings: dict) -> dict:
    """Extract a lightweight summary from the findings JSON for dashboard display."""
    finding_list = findings.get("findings", [])
    return {
        "total": len(finding_list),
        "by_severity": {
            sev: sum(1 for f in finding_list if f.get("severity", "").lower() == sev)
            for sev in ["critical", "warning", "suggestion"]
        },
        "by_blast_radius": {
            br: sum(1 for f in finding_list if f.get("blast_radius", "").lower() == br)
            for br in ["systemic", "modular", "isolated"]
        },
        "categories": list({
            f.get("category") for f in finding_list if f.get("category")
        }),
    }


def _update_status(
    conn, scan_id: str, status: str, error_message: str | None = None
) -> None:
    """Update scan status in database, optionally persisting the failure cause."""
    now = datetime.now(timezone.utc).isoformat()
    with conn.cursor() as cur:
        if error_message is not None:
            cur.execute(
                "UPDATE scans SET status = %s, error_message = %s, completed_at = %s "
                "WHERE id = %s",
                (status, error_message, now, scan_id),
            )
        elif status in ("completed", "failed"):
            cur.execute(
                "UPDATE scans SET status = %s, completed_at = %s WHERE id = %s",
                (status, now, scan_id),
            )
        else:
            cur.execute(
                "UPDATE scans SET status = %s WHERE id = %s",
                (status, scan_id),
            )
    conn.commit()
