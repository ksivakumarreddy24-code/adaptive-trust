
-- ============================================
-- AdaptiveTrust Database Schema
-- PostgreSQL 18
-- ============================================

-- IMPORTANT:
-- This script is intended for a NEW, EMPTY database.
-- Do not execute it on your existing database.

-- ============================================
-- 1. Organisations
-- ============================================

CREATE TABLE organisations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ============================================
-- 2. Users
-- ============================================

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL
        REFERENCES organisations(id),

    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password_hash TEXT NOT NULL,

    role VARCHAR(20) NOT NULL
        CHECK (role IN ('admin', 'doctor', 'employee')),

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_users_org_id
        UNIQUE (organisation_id, id),

    CONSTRAINT uq_users_org_email
        UNIQUE (organisation_id, email)
);


-- ============================================
-- 3. Registered Devices
-- ============================================

CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,

    device_name VARCHAR(150) NOT NULL,

    device_type VARCHAR(20) NOT NULL
        CHECK (device_type IN ('browser', 'android')),

    public_key TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'revoked')),

    registered_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMPTZ,

    CONSTRAINT uq_devices_org_id
        UNIQUE (organisation_id, id),

    CONSTRAINT fk_devices_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id)
);


-- ============================================
-- 4. Sessions
-- ============================================

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,

    token_hash TEXT NOT NULL UNIQUE,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'expired', 'revoked')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_activity TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    device_verified_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT uq_sessions_org_id
        UNIQUE (organisation_id, id),

    -- Required for the challenge composite foreign key.
    CONSTRAINT uq_sessions_org_id_device
        UNIQUE (organisation_id, id, device_id),

    CONSTRAINT fk_sessions_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id),

    CONSTRAINT fk_sessions_device
        FOREIGN KEY (organisation_id, device_id)
        REFERENCES devices(organisation_id, id)
);


-- ============================================
-- 5. One-Time Security Challenges
-- ============================================

CREATE TABLE challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,
    session_id UUID NOT NULL,
    device_id UUID NOT NULL,

    nonce_hash TEXT NOT NULL UNIQUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,

    -- Ensures the challenge device belongs to
    -- the exact session being referenced.
    CONSTRAINT fk_challenges_session_device
        FOREIGN KEY (organisation_id, session_id, device_id)
        REFERENCES sessions(organisation_id, id, device_id)
);


-- ============================================
-- 6. Security Events
-- ============================================

CREATE TABLE security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organisation_id UUID NOT NULL,

    user_id UUID,
    device_id UUID,
    session_id UUID,

    event_type VARCHAR(100) NOT NULL,

    risk_score INTEGER
        CHECK (risk_score BETWEEN 0 AND 100),

    decision VARCHAR(20)
        CHECK (
            decision IN (
                'allow',
                'monitor',
                'step_up',
                'restrict',
                'deny',
                'revoke'
            )
        ),

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_events_organisation
        FOREIGN KEY (organisation_id)
        REFERENCES organisations(id),

    CONSTRAINT fk_events_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id),

    CONSTRAINT fk_events_device
        FOREIGN KEY (organisation_id, device_id)
        REFERENCES devices(organisation_id, id),

    CONSTRAINT fk_events_session
        FOREIGN KEY (organisation_id, session_id)
        REFERENCES sessions(organisation_id, id)
);


-- ============================================
-- 7. Indexes
-- ============================================

CREATE INDEX idx_users_org
    ON users(organisation_id);

CREATE INDEX idx_devices_user
    ON devices(organisation_id, user_id);

CREATE INDEX idx_sessions_user
    ON sessions(organisation_id, user_id);

CREATE INDEX idx_challenges_expiry
    ON challenges(expires_at);

CREATE INDEX idx_events_org_time
    ON security_events(organisation_id, created_at);


-- ============================================
-- END OF ADAPTIVETRUST SCHEMA
-- ============================================
