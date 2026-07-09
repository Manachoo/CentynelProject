-- 002: Extend scans schema and add scan_configs table (web-platform PR 1)
-- Runs automatically after 001 by migrations/run.py (glob *.sql sorted).
-- Idempotent: every statement uses IF NOT EXISTS so it is safe to re-run.

-- ── scan_configs: named, per-user configuration profiles for repos ──────────
-- MVP decision: api_key is stored as PLAINTEXT (single-user, local Docker).
-- TODO(pre-multi-user): encrypt api_key with pgcrypto or external KMS.
CREATE TABLE IF NOT EXISTS scan_configs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         TEXT NOT NULL,
    name            TEXT NOT NULL,
    repo_url        TEXT NOT NULL,
    provider        TEXT,
    model           TEXT,
    use_graphify    BOOLEAN NOT NULL DEFAULT FALSE,
    api_key         TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, repo_url)
);

-- Lookup by authenticated user (list / per-profile access).
CREATE INDEX IF NOT EXISTS idx_scan_configs_user
    ON scan_configs (user_id);

-- Auto-match: exact repo_url lookup per user.
CREATE INDEX IF NOT EXISTS idx_scan_configs_repo
    ON scan_configs (user_id, repo_url);


-- ── scans: new columns for graphify toggle, config profile link, diff support ─
-- scan_configs MUST be created first because config_profile_id references it.
ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS use_graphify          BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS config_profile_id     UUID REFERENCES scan_configs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS finding_fingerprints  JSONB,
    ADD COLUMN IF NOT EXISTS error_message         TEXT;

CREATE INDEX IF NOT EXISTS idx_scans_config_profile
    ON scans (config_profile_id)
    WHERE config_profile_id IS NOT NULL;


-- ── Rollback (NOT auto-executed; run manually to revert) ─────────────────────
-- ALTER TABLE scans
--     DROP COLUMN IF EXISTS error_message,
--     DROP COLUMN IF EXISTS finding_fingerprints,
--     DROP COLUMN IF EXISTS config_profile_id,
--     DROP COLUMN IF EXISTS use_graphify;
-- DROP INDEX IF EXISTS idx_scans_config_profile;
-- DROP INDEX IF EXISTS idx_scan_configs_repo;
-- DROP INDEX IF EXISTS idx_scan_configs_user;
-- DROP TABLE IF EXISTS scan_configs;