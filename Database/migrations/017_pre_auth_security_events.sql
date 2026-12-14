-- Migration 016: Pre-authentication security events + model health tracking
--
-- Purpose:
--   * Allow security_events to record incidents that happen BEFORE a user is
--     authenticated (failed login, OTP abuse, application spam, invitation
--     replay, platform-admin login failures). The original schema made
--     organisation_id NOT NULL because every event came from an authenticated
--     session. That left the most security-relevant events unlogged.
--   * Add a separate platform_admin_security_events table for actions performed
--     by Platform Super Admins (application review, suspend/reactivate) that
--     must remain outside any single tenant's event stream.
--   * Add an ml_model_runs table so the platform can audit who trained a
--     model, when, on which dataset, with which evaluation metrics.
--
-- This migration is additive only. It does not drop or rewrite existing
-- tables. Existing rows in security_events keep their organisation_id and
-- remain tenant-scoped.
--
-- Apply AFTER migrations 001..015. Safe on a fresh DB as well.

BEGIN;

-- 1. Make organisation_id nullable on security_events so we can record
--    pre-authentication incidents (failed login, OTP abuse, application
--    submission, invitation replay). Existing rows are unaffected.
ALTER TABLE security_events
    ALTER COLUMN organisation_id DROP NOT NULL;

-- Index for finding platform-wide pre-auth events quickly.
CREATE INDEX IF NOT EXISTS idx_security_events_event_type_time
    ON security_events (event_type, created_at DESC)
    WHERE organisation_id IS NULL;

-- 2. Separate audit trail for Platform Super Admin actions. These events
--    belong to the platform, never to a tenant.
CREATE TABLE IF NOT EXISTS platform_admin_security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    platform_admin_id UUID REFERENCES platform_admins(id) ON DELETE SET NULL,
    organisation_id UUID REFERENCES organisations(id) ON DELETE SET NULL,
    application_id UUID REFERENCES organisation_applications(id) ON DELETE SET NULL,
    event_type VARCHAR(100) NOT NULL,
    outcome VARCHAR(20) NOT NULL
        CHECK (outcome IN ('success', 'failure', 'denied', 'error')),
    ip INET,
    user_agent TEXT,
    details JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_platform_admin_events_time
    ON platform_admin_security_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_platform_admin_events_admin_time
    ON platform_admin_security_events (platform_admin_id, created_at DESC)
    WHERE platform_admin_id IS NOT NULL;

-- 3. ML model training audit trail. One row per training run.
CREATE TABLE IF NOT EXISTS ml_model_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    model_version INTEGER NOT NULL,
    algorithm VARCHAR(40) NOT NULL,
    dataset_version VARCHAR(60) NOT NULL,
    sample_count INTEGER NOT NULL CHECK (sample_count > 0),
    feature_names JSONB NOT NULL,
    distance_threshold DOUBLE PRECISION,
    evaluation JSONB NOT NULL DEFAULT '{}'::JSONB,
    artifact_path TEXT NOT NULL,
    trained_by VARCHAR(120),
    trained_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_ml_model_runs_time
    ON ml_model_runs (trained_at DESC);

COMMIT;
