-- Add the organisation domain and active/suspended status used by onboarding.
BEGIN;

ALTER TABLE organisation_applications
    ADD COLUMN IF NOT EXISTS domain VARCHAR(255);

ALTER TABLE organisations
    ADD COLUMN IF NOT EXISTS domain VARCHAR(255),
    ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

CREATE INDEX IF NOT EXISTS idx_organisations_active
    ON organisations (is_active);

COMMIT;
