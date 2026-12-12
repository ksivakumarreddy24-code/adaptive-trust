-- Require cryptographic proof from the registered device for each session.
-- Existing sessions intentionally remain unverified and must re-authenticate.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS device_verified_at TIMESTAMPTZ;

COMMENT ON COLUMN sessions.device_verified_at IS
    'Timestamp when this session proved possession of its registered device private key.';
