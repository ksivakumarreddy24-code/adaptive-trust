BEGIN;

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_type VARCHAR(12) NOT NULL CHECK (account_type IN ('tenant', 'platform')),
    organisation_id UUID REFERENCES organisations(id) ON DELETE CASCADE,
    user_id UUID,
    platform_admin_id UUID REFERENCES platform_admins(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    requested_ip INET,
    CONSTRAINT password_reset_account_shape CHECK (
      (account_type = 'tenant' AND organisation_id IS NOT NULL AND user_id IS NOT NULL AND platform_admin_id IS NULL)
      OR
      (account_type = 'platform' AND organisation_id IS NULL AND user_id IS NULL AND platform_admin_id IS NOT NULL)
    ),
    CONSTRAINT fk_password_reset_tenant_user FOREIGN KEY (organisation_id, user_id)
      REFERENCES users(organisation_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_password_reset_expiry ON password_reset_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_password_reset_tenant_user ON password_reset_tokens(organisation_id, user_id) WHERE account_type = 'tenant';
CREATE INDEX IF NOT EXISTS idx_password_reset_platform_admin ON password_reset_tokens(platform_admin_id) WHERE account_type = 'platform';

COMMIT;
