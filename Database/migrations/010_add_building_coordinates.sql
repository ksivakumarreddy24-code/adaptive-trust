ALTER TABLE organisation_buildings
    ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_building_coordinates_valid'
    ) THEN
        ALTER TABLE organisation_buildings
        ADD CONSTRAINT ck_building_coordinates_valid CHECK (
            (latitude IS NULL AND longitude IS NULL)
            OR (
                latitude BETWEEN -90 AND 90
                AND longitude BETWEEN -180 AND 180
            )
        );
    END IF;
END $$;
