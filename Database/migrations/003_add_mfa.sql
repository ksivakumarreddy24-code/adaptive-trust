-- ============================================
-- AdaptiveTrust MFA
-- ============================================

-- One MFA authenticator per user per organisation.
CREATE TABLE user_mfa (
    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,

    encrypted_secret TEXT NOT NULL,

    enabled BOOLEAN NOT NULL DEFAULT FALSE,

    -- Prevents reuse of a previously accepted TOTP time step.
    last_used_step BIGINT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (organisation_id, user_id),

    CONSTRAINT fk_user_mfa_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id)
);

-- Pre-authentication challenges.
CREATE TABLE mfa_login_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,

    token_hash TEXT NOT NULL UNIQUE,

    attempts INTEGER NOT NULL DEFAULT 0
        CHECK (attempts >= 0),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,

    CONSTRAINT fk_mfa_challenge_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id),

    CONSTRAINT fk_mfa_challenge_device
        FOREIGN KEY (organisation_id, device_id)
        REFERENCES devices(organisation_id, id)
);

CREATE INDEX idx_mfa_challenges_expiry
    ON mfa_login_challenges(expires_at);

CREATE INDEX idx_mfa_challenges_user
    ON mfa_login_challenges(organisation_id, user_id);