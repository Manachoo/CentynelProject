"""Celery tasks for the workers app.

``launch_scan_worker`` — legacy subprocess-based task (kept for rollback).
``run_audit_task`` — Docker SDK-based task that launches ephemeral
ia-forense containers, captures JSON stdout, and persists results to
``ScanReport.ai_verdict``.
"""

import json
import logging

import docker
from celery import shared_task
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)


@shared_task
def launch_scan_worker(report_id, repo_name, commit_hash):
    """Legacy subprocess-based scan worker (kept for rollback)."""
    import os
    import subprocess

    import requests

    print(f"Launching scan worker for report {report_id}, repo {repo_name}, commit {commit_hash}")

    motor_ia_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'motor-ia'))
    callback_url = "http://localhost:8000/api/scan/callback/"

    env = os.environ.copy()
    if 'VIRTUAL_ENV' in env:
        del env['VIRTUAL_ENV']

    try:
        result = subprocess.run(
            ["uv", "run", "python", "auditor_mcp.py"],
            cwd=motor_ia_path,
            env=env,
            capture_output=True,
            text=True,
            check=True
        )

        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "COMPLETED",
            "verdict": result.stdout
        })
        print(f"Successfully finished scan for report {report_id}")

    except subprocess.CalledProcessError as e:
        print(f"Scan failed for report {report_id}: {e.stderr}")
        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "FAILED",
            "verdict": f"Command failed with exit code {e.returncode}\n\nError output:\n{e.stderr}\n\nStandard output:\n{e.stdout}"
        })
    except Exception as e:
        print(f"Error executing scan worker for report {report_id}: {str(e)}")
        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "FAILED",
            "verdict": f"Exception occurred: {str(e)}"
        })


@shared_task(bind=True, max_retries=2, default_retry_delay=30)
def run_audit_task(self, report_id: int, repo_url: str) -> dict:
    """Launch an ia-forense audit container, capture JSON results, persist to ScanReport.

    Flow:
        1. Update ``ScanReport.status`` to ``IN_PROGRESS``.
        2. Create a container from ``ia-forense:latest`` with resource limits.
        3. Wait for the container to exit (with timeout).
        4. Capture stdout logs, parse as JSON.
        5. Persist parsed JSON to ``ScanReport.ai_verdict``.
        6. Update status to ``COMPLETED`` or ``FAILED``.
        7. Remove the container (always, via ``finally``).

    Args:
        report_id: Primary key of the ``ScanReport`` to update.
        repo_url: GitHub repository URL to audit.

    Returns:
        Dict with ``status`` and ``report_id``.
    """
    from api.models import ScanReport

    report = ScanReport.objects.get(pk=report_id)
    report.status = "IN_PROGRESS"
    report.save(update_fields=["status"])

    container = None
    try:
        client = docker.from_env()

        environment = {
            "IA_API_KEY": settings.IA_API_KEY,
            "IA_PROVIDER": settings.IA_PROVIDER,
        }
        if settings.IA_MODEL:
            environment["IA_MODEL"] = settings.IA_MODEL

        container = client.containers.run(
            image="ia-forense:latest",
            command=["audit", repo_url, "--format", "json", "--quiet"],
            environment=environment,
            mem_limit="2g",
            cpu_period=100000,
            cpu_quota=200000,
            network_mode="bridge",
            detach=True,
        )

        timeout = getattr(settings, "IA_CONTAINER_TIMEOUT", 600)
        result = container.wait(timeout=timeout)
        exit_code = result.get("StatusCode", -1)

        stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
        stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")

        if exit_code != 0:
            report.status = "FAILED"
            report.ai_verdict = {
                "status": "failed",
                "error": f"Container exited with code {exit_code}",
                "stderr": stderr,
                "exit_code": exit_code,
            }
            report.completed_at = timezone.now()
            report.save(update_fields=["status", "ai_verdict", "completed_at"])
            return {"status": "FAILED", "report_id": report_id}

        # Exit code 0 — parse JSON stdout.
        try:
            parsed = json.loads(stdout)
        except (json.JSONDecodeError, ValueError):
            report.status = "FAILED"
            report.ai_verdict = {
                "status": "failed",
                "error": "Invalid JSON output from container",
                "raw_stdout": stdout,
                "exit_code": exit_code,
            }
            report.completed_at = timezone.now()
            report.save(update_fields=["status", "ai_verdict", "completed_at"])
            return {"status": "FAILED", "report_id": report_id}

        report.status = "COMPLETED"
        report.ai_verdict = parsed
        report.completed_at = timezone.now()
        report.save(update_fields=["status", "ai_verdict", "completed_at"])
        return {"status": "COMPLETED", "report_id": report_id}

    except docker.errors.APIError as exc:
        logger.exception("Docker API error for report %s", report_id)
        report.status = "FAILED"
        report.ai_verdict = {"status": "failed", "error": f"Docker API error: {exc}"}
        report.completed_at = timezone.now()
        report.save(update_fields=["status", "ai_verdict", "completed_at"])
        return {"status": "FAILED", "report_id": report_id}

    except Exception as exc:
        # Timeout or unexpected error.
        logger.exception("Unexpected error for report %s", report_id)

        if container is not None:
            try:
                container.stop(timeout=5)
            except Exception:
                pass

        report.status = "FAILED"
        error_msg = str(exc)
        if "timeout" in error_msg.lower() or "Read timed out" in error_msg:
            error_msg = f"Container timed out: {exc}"
        report.ai_verdict = {"status": "failed", "error": error_msg}
        report.completed_at = timezone.now()
        report.save(update_fields=["status", "ai_verdict", "completed_at"])
        return {"status": "FAILED", "report_id": report_id}

    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception:
                logger.warning("Failed to remove container %s", container.id, exc_info=True)
