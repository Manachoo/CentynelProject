"""Quota enforcement — repo size limits and monthly scan caps."""

import logging
from datetime import datetime, timezone

from api.config import settings

logger = logging.getLogger(__name__)


class QuotaExceeded(Exception):
    """Raised when a user exceeds their plan limits."""


def check_repo_size(repo_size_mb: float, tier: str = "free") -> None:
    """Raise QuotaExceeded if the repo exceeds the tier limit."""
    if tier == "free" and repo_size_mb > settings.free_tier_max_repo_size_mb:
        raise QuotaExceeded(
            f"Repository size ({repo_size_mb:.0f} MB) exceeds "
            f"free tier limit ({settings.free_tier_max_repo_size_mb} MB). "
            "Upgrade your plan to analyze larger repositories."
        )


async def check_monthly_quota(user_id: str, conn) -> None:
    """Raise QuotaExceeded if the user has reached their monthly scan limit.

    A no-op when ``settings.quota_enabled`` is False (MVP convenience so local
    dev / demo mode can submit unlimited scans).
    """
    if not settings.quota_enabled:
        logger.info("Quota enforcement disabled (QUOTA_ENABLED=false) — skipping check")
        return

    start = _start_of_month()

    with conn.cursor() as cur:
        cur.execute(
            """SELECT COUNT(*) FROM scans
               WHERE user_id = %s
               AND created_at >= %s
               AND status != 'failed'""",
            (user_id, start),
        )
        count = cur.fetchone()[0]

    logger.info("User %s: %d scans this month", user_id, count)

    if count >= settings.free_tier_max_scans_per_month:
        raise QuotaExceeded(
            f"Monthly scan limit reached ({settings.free_tier_max_scans_per_month}). "
            "Upgrade your plan for more scans."
        )


def _start_of_month() -> str:
    now = datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()
