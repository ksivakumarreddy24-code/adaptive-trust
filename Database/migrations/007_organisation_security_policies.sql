
CREATE TABLE organisation_security_policies (
    organisation_id UUID PRIMARY KEY
        REFERENCES organisations(id) ON DELETE CASCADE,

    require_mfa BOOLEAN NOT NULL DEFAULT FALSE,
    require_device_approval BOOLEAN NOT NULL DEFAULT TRUE,

    idle_timeout_minutes INTEGER NOT NULL DEFAULT 30,
    absolute_session_hours INTEGER NOT NULL DEFAULT 8,

    monitor_threshold INTEGER NOT NULL DEFAULT 25,
    challenge_threshold INTEGER NOT NULL DEFAULT 50,
    restrict_threshold INTEGER NOT NULL DEFAULT 75,

    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT valid_idle_timeout
        CHECK (idle_timeout_minutes BETWEEN 5 AND 1440),

    CONSTRAINT valid_session_hours
        CHECK (absolute_session_hours BETWEEN 1 AND 168),

    CONSTRAINT valid_risk_thresholds
        CHECK (
            monitor_threshold BETWEEN 1 AND 99
            AND challenge_threshold BETWEEN 2 AND 100
            AND restrict_threshold BETWEEN 3 AND 100
            AND monitor_threshold < challenge_threshold
            AND challenge_threshold < restrict_threshold
        ),

    CONSTRAINT policy_updated_by_fk
        FOREIGN KEY (organisation_id, updated_by)
        REFERENCES users(organisation_id, id)
);

CREATE TABLE organisation_policy_audit (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    changed_by UUID NOT NULL,
    previous_values JSONB NOT NULL,
    new_values JSONB NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (organisation_id)
        REFERENCES organisations(id) ON DELETE CASCADE,

    FOREIGN KEY (organisation_id, changed_by)
        REFERENCES users(organisation_id, id)
);

CREATE INDEX idx_policy_audit_org_date
    ON organisation_policy_audit(organisation_id, changed_at DESC);
