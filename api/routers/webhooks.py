"""GitHub/GitLab webhook receiver — CI/CD integration."""

import logging

from fastapi import APIRouter, HTTPException, Request

from api.models.schemas import WebhookResponse
from api.services import scan_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


@router.post("/github", response_model=WebhookResponse, status_code=202)
async def github_webhook(request: Request):
    """Receive GitHub push events and trigger an automated audit.

    In production, validate the X-Hub-Signature-256 header using the webhook secret.
    """
    payload = await request.json()

    repo_full_name = payload.get("repository", {}).get("full_name")
    commit_hash = payload.get("after", "")

    if not repo_full_name:
        raise HTTPException(status_code=400, detail="Missing repository info")

    repo_url = f"https://github.com/{repo_full_name}"
    logger.info("Webhook received: %s @ %s", repo_url, commit_hash[:8])

    # Webhook scans use a dedicated CI user
    scan_id = await scan_service.create_scan(
        user_id="ci-bot",
        repo_url=repo_url,
        github_token=None,
    )

    return WebhookResponse(message="Webhook received. Scan queued.", scan_id=scan_id)
