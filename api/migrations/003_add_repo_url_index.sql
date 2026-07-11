-- 003: Add composite index for repo-centric scan history queries.
-- Runs automatically after 002 by migrations/run.py (glob *.sql sorted).
-- Idempotent: the CREATE statement uses IF NOT EXISTS so re-running is a no-op.

-- Optimizes GET /scans/repos (DISTINCT ON per repo + per-repo aggregation)
-- and GET /scans/?repo_url= (per-user + per-repo scan listing): both filter by
-- (user_id, repo_url) and order by created_at DESC, so a single B-tree index
-- over all three columns serves both access paths index-only.
CREATE INDEX IF NOT EXISTS idx_scans_user_repo_created
    ON scans (user_id, repo_url, created_at DESC);


-- ── Rollback (NOT auto-executed; run manually to revert) ─────────────────────
-- DROP INDEX IF EXISTS idx_scans_user_repo_created;