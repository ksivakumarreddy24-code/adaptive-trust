-- AdaptiveTrust approximate location metadata.
-- Apply this migration once to the existing database.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS last_location_lat DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS last_location_lon DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS last_location_country CHAR(2),
    ADD COLUMN IF NOT EXISTS last_location_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'sessions_location_lat_valid'
    ) THEN
        ALTER TABLE sessions
            ADD CONSTRAINT sessions_location_lat_valid
            CHECK (
                last_location_lat IS NULL
                OR last_location_lat BETWEEN -90 AND 90
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'sessions_location_lon_valid'
    ) THEN
        ALTER TABLE sessions
            ADD CONSTRAINT sessions_location_lon_valid
            CHECK (
                last_location_lon IS NULL
                OR last_location_lon BETWEEN -180 AND 180
            );
    END IF;
END
$$;
