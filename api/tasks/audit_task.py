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

from api.config import settings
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
) -> dict:
    """Clone a repo, run the audit in an ephemeral Docker container, save results.

    The container is destroyed after the audit (--rm).
    Only the structured findings JSON is persisted — zero source code stored.
    """
    # Direct DB connection for worker (bypasses FastAPI dependency injection)
    import psycopg2
    import psycopg2.extras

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
        )

        # 2. Save structured findings (no source code stored)
        _save_findings(conn, scan_id, findings)

        # 3. Mark as completed
        _update_status(conn, scan_id, "completed")

        return {"scan_id": scan_id, "status": "completed"}

    except subprocess.TimeoutExpired:
        logger.error("Audit timed out for scan %s", scan_id)
        _update_status(conn, scan_id, "failed")
        raise

    except Exception as exc:
        logger.exception("Audit failed for scan %s: %s", scan_id, exc)
        _update_status(conn, scan_id, "failed")
        raise self.retry(exc=exc)

    finally:
        conn.close()


def _run_audit_container(
    repo_url: str, 
    github_token: str | None,
    api_key: str | None,
    provider: str,
    model_name: str | None,
) -> dict:
    """Run the audit inside an ephemeral Docker container.

    The container is destroyed on exit (--rm).
    Network access is needed for: git clone + LLM API calls.
    """
    cmd = [
        "docker", "run", "--rm",           # --rm = destroy container on exit
    ]

    # Map our provider to the legacy IA_PROVIDER or the new OPENAI_API_KEY
    if provider == "openrouter":
        cmd.extend(["-e", "OPENAI_BASE_URL=https://openrouter.ai/api/v1"])
        cmd.extend(["-e", f"IA_PROVIDER=openrouter"])
        if api_key:
            cmd.extend(["-e", f"OPENAI_API_KEY={api_key}"])
            # Fallback for old IA_API_KEY
            cmd.extend(["-e", f"IA_API_KEY={api_key}"])
        if model_name:
            cmd.extend(["-e", f"OPENAI_MODEL={model_name}"])
    else:
        cmd.extend(["-e", f"IA_PROVIDER={provider}"])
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
        capture_output=True,
        text=True,
        timeout=settings.audit_timeout_seconds,
    )

    if result.returncode != 0:
        logger.error("Audit container stderr: %s", result.stderr)
        raise RuntimeError(f"Audit container failed with exit code {result.returncode}")

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.error("Failed to parse audit output as JSON: %s", result.stdout[:500])
        raise RuntimeError("Audit output is not valid JSON")


def _save_findings(conn, scan_id: str, findings: dict) -> None:
    """Persist only the structured findings JSON. No source code stored."""
    summary = _extract_summary(findings)
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET findings = %s, summary = %s WHERE id = %s",
            (json.dumps(findings), json.dumps(summary), scan_id),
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


def _update_status(conn, scan_id: str, status: str) -> None:
    """Update scan status in database."""
    now = datetime.now(timezone.utc).isoformat()
    with conn.cursor() as cur:
        if status in ("completed", "failed"):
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
