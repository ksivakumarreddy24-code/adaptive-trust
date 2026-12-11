-- Short-lived, single-use email verification codes for browser enrollment.
-- Never store the actual OTP; only its keyed hash is stored.

CREATE TABLE device_enrollment_email_otps (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,

    code_hash CHAR(64) NOT NULL,

    attempts INTEGER NOT NULL DEFAULT 0
        CHECK (attempts BETWEEN 0 AND 5),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,

    CONSTRAINT fk_device_email_otp_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id)
        ON DELETE CASCADE,

    CONSTRAINT valid_device_email_otp_expiry
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_device_email_otps_user
    ON device_enrollment_email_otps(
        organisation_id,
        user_id,
        created_at DESC
    );

CREATE INDEX idx_device_email_otps_expiry
    ON device_enrollment_email_otps(expires_at);
