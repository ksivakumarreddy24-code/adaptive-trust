-- Track whether a new user is waiting for approval, approved or rejected.
BEGIN;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS access_status VARCHAR(20) NOT NULL DEFAULT 'approved'
    CHECK (access_status IN ('pending', 'approved', 'rejected'));

UPDATE users
SET access_status = CASE WHEN is_active THEN 'approved' ELSE 'pending' END
WHERE access_status = 'approved' AND is_active = FALSE;

CREATE INDEX IF NOT EXISTS idx_users_pending_access
    ON users (organisation_id, created_at)
    WHERE access_status = 'pending';

COMMIT;
