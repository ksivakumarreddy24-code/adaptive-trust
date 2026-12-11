
-- AdaptiveTrust request metadata and frequency tracking.
-- Apply this migration to the existing database only once.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS last_ip INET,
    ADD COLUMN IF NOT EXISTS last_user_agent TEXT,
    ADD COLUMN IF NOT EXISTS request_window_started_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS request_count INTEGER NOT NULL DEFAULT 0;

-- Prevent invalid negative request counts.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'sessions_request_count_nonnegative'
    ) THEN
        ALTER TABLE sessions
            ADD CONSTRAINT sessions_request_count_nonnegative
            CHECK (request_count >= 0);
    END IF;
END
$$;
