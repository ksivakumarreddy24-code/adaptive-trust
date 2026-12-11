-- AdaptiveTrust location hierarchy, one-time QR check-ins and observation history.
-- Review and test against adaptivetrust_test before applying to the main database.

CREATE TABLE IF NOT EXISTS organisation_buildings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    name VARCHAR(150) NOT NULL,
    address TEXT,
    city VARCHAR(100),
    country VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_buildings_org_id UNIQUE (organisation_id, id),
    CONSTRAINT uq_buildings_org_name UNIQUE (organisation_id, name)
);

CREATE TABLE IF NOT EXISTS location_floors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    building_id UUID NOT NULL,
    name VARCHAR(100) NOT NULL,
    floor_number INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_floors_org_id UNIQUE (organisation_id, id),
    CONSTRAINT uq_floors_building_number UNIQUE (organisation_id, building_id, floor_number),
    CONSTRAINT fk_floors_building FOREIGN KEY (organisation_id, building_id)
        REFERENCES organisation_buildings(organisation_id, id)
);

CREATE TABLE IF NOT EXISTS location_zones (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    floor_id UUID NOT NULL,
    name VARCHAR(120) NOT NULL,
    zone_type VARCHAR(50) NOT NULL DEFAULT 'general',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_zones_org_id UNIQUE (organisation_id, id),
    CONSTRAINT uq_zones_floor_name UNIQUE (organisation_id, floor_id, name),
    CONSTRAINT fk_zones_floor FOREIGN KEY (organisation_id, floor_id)
        REFERENCES location_floors(organisation_id, id)
);

CREATE TABLE IF NOT EXISTS location_qr_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    zone_id UUID NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT fk_qr_zone FOREIGN KEY (organisation_id, zone_id)
        REFERENCES location_zones(organisation_id, id),
    CONSTRAINT fk_qr_creator FOREIGN KEY (organisation_id, created_by)
        REFERENCES users(organisation_id, id)
);

CREATE TABLE IF NOT EXISTS location_observations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    session_id UUID,
    source VARCHAR(30) NOT NULL CHECK (source IN ('ip_geolocation', 'qr_check_in', 'gps', 'ble')),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    country VARCHAR(100),
    building_id UUID,
    floor_id UUID,
    zone_id UUID,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT fk_observation_user FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id),
    CONSTRAINT fk_observation_session FOREIGN KEY (organisation_id, session_id)
        REFERENCES sessions(organisation_id, id),
    CONSTRAINT fk_observation_building FOREIGN KEY (organisation_id, building_id)
        REFERENCES organisation_buildings(organisation_id, id),
    CONSTRAINT fk_observation_floor FOREIGN KEY (organisation_id, floor_id)
        REFERENCES location_floors(organisation_id, id),
    CONSTRAINT fk_observation_zone FOREIGN KEY (organisation_id, zone_id)
        REFERENCES location_zones(organisation_id, id),
    CONSTRAINT ck_observation_latitude CHECK (latitude IS NULL OR latitude BETWEEN -90 AND 90),
    CONSTRAINT ck_observation_longitude CHECK (longitude IS NULL OR longitude BETWEEN -180 AND 180)
);

CREATE INDEX IF NOT EXISTS idx_location_observations_org_time
    ON location_observations(organisation_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_location_observations_user_time
    ON location_observations(organisation_id, user_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_location_qr_active
    ON location_qr_tokens(organisation_id, expires_at)
    WHERE used_at IS NULL AND revoked_at IS NULL;
