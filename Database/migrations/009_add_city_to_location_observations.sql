ALTER TABLE location_observations
ADD COLUMN IF NOT EXISTS city VARCHAR(100);

CREATE INDEX IF NOT EXISTS idx_location_observations_city
ON location_observations (organisation_id, city);
