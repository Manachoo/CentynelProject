"""Supabase client — used only in cloud mode (SUPABASE_URL set).

In local Docker dev, the API uses direct psycopg2 connections instead.
"""

import logging

from api.config import settings

logger = logging.getLogger(__name__)


def get_supabase():
    """Return a Supabase client (cloud mode) or None (local mode).

    In local mode, routes use psycopg2 directly.
    In cloud mode, routes use the Supabase client for DB + Auth.
    """
    if not settings.supabase_url:
        logger.debug("Supabase URL not set — using local DB mode")
        return None

    from supabase import Client, create_client

    supabase: Client = create_client(
        settings.supabase_url,
        settings.supabase_service_role_key,
    )
    return supabase
