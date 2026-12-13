BEGIN;

-- Customer-facing identifier for each tenant. Existing organisations receive
-- a generated code before the NOT NULL and UNIQUE constraints are enforced.
ALTER TABLE organisations
    ADD COLUMN IF NOT EXISTS organisation_code VARCHAR(20);

UPDATE organisations
SET organisation_code =
    'AT-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10))
WHERE organisation_code IS NULL;

ALTER TABLE organisations
    ALTER COLUMN organisation_code SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_organisations_code
    ON organisations (organisation_code);

-- Platform administrators are separate from tenant users.
CREATE TABLE IF NOT EXISTS platform_admins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL,
    password_hash TEXT NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMPTZ,
    CONSTRAINT uq_platform_admin_email UNIQUE (email)
);

-- Platform-admin sessions use opaque bearer tokens; only their hashes are stored.
CREATE TABLE IF NOT EXISTS platform_admin_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    platform_admin_id UUID NOT NULL
        REFERENCES platform_admins(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_ip INET,
    last_user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_platform_admin_sessions_active
    ON platform_admin_sessions (platform_admin_id, expires_at)
    WHERE revoked_at IS NULL;

-- Public organisation applications, reviewed only by platform administrators.
CREATE TABLE IF NOT EXISTS organisation_applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_name VARCHAR(150) NOT NULL,
    organisation_type VARCHAR(30) NOT NULL
        CHECK (organisation_type IN
            ('hospital', 'college', 'school', 'office', 'enterprise', 'other')),
    official_email VARCHAR(255) NOT NULL,
    contact_name VARCHAR(150) NOT NULL,
    contact_phone VARCHAR(30),
    address TEXT,
    city VARCHAR(100),
    country VARCHAR(100),
    website VARCHAR(255),
    first_admin_name VARCHAR(150) NOT NULL,
    first_admin_email VARCHAR(255) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewed_by UUID REFERENCES platform_admins(id),
    reviewed_at TIMESTAMPTZ,
    review_notes TEXT,
    organisation_id UUID UNIQUE REFERENCES organisations(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_org_applications_status_created
    ON organisation_applications (status, created_at DESC);

-- One-use invitations: persist only a hash of the random invitation token.
CREATE TABLE IF NOT EXISTS organisation_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    application_id UUID NOT NULL UNIQUE
        REFERENCES organisation_applications(id),
    email VARCHAR(255) NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES platform_admins(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_org_invitations_email
    ON organisation_invitations (lower(email));

COMMIT;
