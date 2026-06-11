-- 001: Create scans table
-- Runs automatically on first API startup via migrations/run.py
-- To reset: docker compose down -v && docker compose up

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS scans (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id       TEXT NOT NULL,
    repo_url      TEXT NOT NULL,
    commit_hash   TEXT,
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    findings      JSONB,
    summary       JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at  TIMESTAMPTZ
);

-- Index for listing a user's scans (newest first)
CREATE INDEX IF NOT EXISTS idx_scans_user_created
    ON scans (user_id, created_at DESC);

-- Index for status polling
CREATE INDEX IF NOT EXISTS idx_scans_status
    ON scans (status)
    WHERE status IN ('pending', 'running');

-- ── MVP: simple row-level access ─────────────────────────────────
-- In production with Supabase, RLS policies replace this.
-- For local Docker testing, the API enforces user_id in queries.

-- Seed a test user for local development
-- Password: "test123456" (bcrypt hash)
-- In production with Supabase, auth is handled by Supabase Auth (GoTrue).
-- This table is only for local Docker testing without Supabase Auth.
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    tier          TEXT NOT NULL DEFAULT 'free'
                  CHECK (tier IN ('free', 'pro', 'enterprise')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed test user (idempotent)
INSERT INTO users (id, email, password_hash, tier)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'test@ia-forense.dev',
    -- bcrypt hash of "test123456"
    '$2b$12$LJ3m4ys3GZfnYMz8kVsKaOTSxkyMvhTpgXPEOlrzbCFqVJWKNYS7u',
    'free'
) ON CONFLICT (id) DO NOTHING;

-- Seed a completed scan for demo (idempotent)
INSERT INTO scans (id, user_id, repo_url, commit_hash, status, findings, summary)
VALUES (
    '00000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000001',
    'https://github.com/juice-shop/juice-shop',
    'abc123def',
    'completed',
    '{"findings":[]}'::jsonb,
    '{"total":0,"by_severity":{},"by_blast_radius":{},"categories":[]}'::jsonb
) ON CONFLICT (id) DO NOTHING;
