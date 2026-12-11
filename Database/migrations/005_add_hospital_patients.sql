-- Hospital patient records for the AdaptiveTrust demo.
-- Apply this migration to adaptivetrust and adaptivetrust_test.

-- Allow the nurse role in the existing user table.
ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_role_check;

ALTER TABLE users
    ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'doctor', 'nurse', 'employee'));

-- Patient details.
CREATE TABLE IF NOT EXISTS patients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    patient_code VARCHAR(30) NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    age INTEGER NOT NULL CHECK (age BETWEEN 0 AND 120),
    sex VARCHAR(20) NOT NULL,
    department VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_patients_org_id
        UNIQUE (organisation_id, id),

    CONSTRAINT uq_patients_org_code
        UNIQUE (organisation_id, patient_code),

    CONSTRAINT fk_patients_organisation
        FOREIGN KEY (organisation_id)
        REFERENCES organisations(id)
);

-- Patient access assignments.
CREATE TABLE IF NOT EXISTS patient_assignments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    patient_id UUID NOT NULL,
    user_id UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_patient_assignment
        UNIQUE (organisation_id, patient_id, user_id),

    CONSTRAINT fk_assignment_patient
        FOREIGN KEY (organisation_id, patient_id)
        REFERENCES patients(organisation_id, id),

    CONSTRAINT fk_assignment_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id)
);

-- Patient records. Only fictional demo data will be inserted.
CREATE TABLE IF NOT EXISTS patient_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    patient_id UUID NOT NULL,
    record_type VARCHAR(40) NOT NULL
        CHECK (
            record_type IN (
                'clinical_note',
                'diagnosis',
                'treatment',
                'nursing_observation',
                'care_instruction'
            )
        ),
    content TEXT NOT NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_record_patient
        FOREIGN KEY (organisation_id, patient_id)
        REFERENCES patients(organisation_id, id),

    CONSTRAINT fk_record_author
        FOREIGN KEY (organisation_id, created_by)
        REFERENCES users(organisation_id, id)
);

CREATE INDEX IF NOT EXISTS idx_patients_organisation
    ON patients(organisation_id);

CREATE INDEX IF NOT EXISTS idx_assignments_user
    ON patient_assignments(organisation_id, user_id);

CREATE INDEX IF NOT EXISTS idx_patient_records_patient
    ON patient_records(organisation_id, patient_id);
