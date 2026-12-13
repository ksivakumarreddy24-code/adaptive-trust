-- 012: Multi-organisation configuration and configurable RBAC.
--
-- Backward compatible:
--   * No existing table or row is dropped or deleted.
--   * users.role is kept as each user's PRIMARY role key.
--   * The old fixed-list CHECK on users.role is replaced by a format check so
--     organisation-specific role keys (teacher, manager, ...) can be stored.
--   * Existing organisations are treated as 'hospital' (the first demo
--     environment) and receive the hospital role templates.
--
-- Test on adaptivetrust_test first. Rollback: Database/rollback/012_rollback.sql

BEGIN;

-- ------------------------------------------------------------
-- 1. Organisation type and branding
-- ------------------------------------------------------------
ALTER TABLE organisations
    ADD COLUMN IF NOT EXISTS organisation_type VARCHAR(30) NOT NULL DEFAULT 'hospital',
    ADD COLUMN IF NOT EXISTS branding JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS default_theme VARCHAR(10) NOT NULL DEFAULT 'dark';

ALTER TABLE organisations
    DROP CONSTRAINT IF EXISTS organisations_type_check;
ALTER TABLE organisations
    ADD CONSTRAINT organisations_type_check
    CHECK (organisation_type IN
        ('hospital', 'college', 'school', 'office', 'enterprise', 'other'));

ALTER TABLE organisations
    DROP CONSTRAINT IF EXISTS organisations_theme_check;
ALTER TABLE organisations
    ADD CONSTRAINT organisations_theme_check
    CHECK (default_theme IN ('dark', 'light'));

-- ------------------------------------------------------------
-- 2. Global permission catalogue
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS permissions (
    key         VARCHAR(60) PRIMARY KEY,
    category    VARCHAR(40) NOT NULL,
    description TEXT NOT NULL,
    is_privileged BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO permissions (key, category, description, is_privileged) VALUES
 ('org.view',               'organisation', 'View own organisation profile and own permissions', FALSE),
 ('org.settings.manage',    'organisation', 'Change organisation branding and default theme', TRUE),
 ('dashboard.view',         'security',     'View security dashboard summary and recent events', FALSE),
 ('monitoring.view',        'security',     'View security monitoring events, analytics and alerts', FALSE),
 ('devices.view',           'devices',      'List organisation devices', FALSE),
 ('devices.manage',         'devices',      'Approve and revoke devices', TRUE),
 ('users.view_pending',     'users',        'List pending user registrations', FALSE),
 ('users.approve',          'users',        'Approve pending user registrations', TRUE),
 ('locations.view',         'locations',    'View location hierarchy and location history', FALSE),
 ('locations.manage',       'locations',    'Create buildings, floors, zones and QR tokens', TRUE),
 ('policies.view',          'policies',     'View security policies and policy history', FALSE),
 ('policies.manage',        'policies',     'Change security policies', TRUE),
 ('roles.view',             'access',       'View roles and permission assignments', FALSE),
 ('roles.manage',           'access',       'Create roles, change role permissions, assign roles', TRUE),
 ('demo.run',               'demo',         'Run demonstration security scenarios', TRUE),
 ('patients.view_all',      'hospital',     'View all patients in the organisation', FALSE),
 ('patients.view_assigned', 'hospital',     'View only patients assigned to the user', FALSE),
 ('records.view_all_types', 'hospital',     'View every patient record type', FALSE),
 ('records.view_nursing_types', 'hospital', 'View nursing observation, care instruction and treatment records', FALSE)
ON CONFLICT (key) DO NOTHING;

-- ------------------------------------------------------------
-- 3. Role templates per organisation type (configuration data)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_templates (
    organisation_type VARCHAR(30) NOT NULL,
    role_key          VARCHAR(20) NOT NULL,
    display_name      VARCHAR(80) NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    permissions       TEXT[] NOT NULL DEFAULT '{}',
    self_registerable BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (organisation_type, role_key),
    CONSTRAINT role_templates_key_format
        CHECK (role_key ~ '^[a-z][a-z0-9_]{1,19}$')
);

-- Helper arrays reused below.
-- security read-only set
INSERT INTO role_templates
    (organisation_type, role_key, display_name, description, permissions, self_registerable)
VALUES
 -- Hospital
 ('hospital','admin','Organisation administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital' OR key = 'patients.view_all' OR key = 'records.view_all_types'), FALSE),
 ('hospital','doctor','Doctor','Clinician with access to assigned patients',
    ARRAY['org.view','patients.view_assigned','records.view_all_types'], TRUE),
 ('hospital','nurse','Nurse','Nursing staff with access to assigned patients (nursing records only)',
    ARRAY['org.view','patients.view_assigned','records.view_nursing_types'], TRUE),
 ('hospital','employee','Employee','General staff with no patient access',
    ARRAY['org.view'], FALSE),
 ('hospital','receptionist','Receptionist','Front desk (example role, no patient records)',
    ARRAY['org.view'], FALSE),
 ('hospital','pharmacist','Pharmacist','Pharmacy staff (example role, no patient records)',
    ARRAY['org.view'], FALSE),
 ('hospital','security_officer','Security officer','Read-only security monitoring',
    ARRAY['org.view','dashboard.view','monitoring.view','devices.view','locations.view','policies.view','roles.view','users.view_pending'], FALSE),
 -- College
 ('college','admin','Administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital'), FALSE),
 ('college','principal','Principal','Read-only oversight of security and locations',
    ARRAY['org.view','dashboard.view','monitoring.view','locations.view','policies.view'], FALSE),
 ('college','teacher','Teacher','Teaching staff',ARRAY['org.view'], TRUE),
 ('college','student','Student','Enrolled student',ARRAY['org.view'], TRUE),
 ('college','staff','Staff','Non-teaching staff',ARRAY['org.view'], TRUE),
 -- School
 ('school','admin','Administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital'), FALSE),
 ('school','principal','Principal','Read-only oversight of security and locations',
    ARRAY['org.view','dashboard.view','monitoring.view','locations.view','policies.view'], FALSE),
 ('school','teacher','Teacher','Teaching staff',ARRAY['org.view'], TRUE),
 ('school','student','Student','Enrolled student',ARRAY['org.view'], TRUE),
 ('school','staff','Staff','Non-teaching staff',ARRAY['org.view'], TRUE),
 -- Office
 ('office','admin','Administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital'), FALSE),
 ('office','manager','Manager','Team manager with read-only overview',
    ARRAY['org.view','dashboard.view','locations.view'], TRUE),
 ('office','employee','Employee','General employee',ARRAY['org.view'], TRUE),
 ('office','it_security_officer','IT security officer','Read-only security monitoring and device list',
    ARRAY['org.view','dashboard.view','monitoring.view','devices.view','locations.view','policies.view','roles.view','users.view_pending'], FALSE),
 -- Enterprise
 ('enterprise','admin','Administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital'), FALSE),
 ('enterprise','manager','Manager','Team manager with read-only overview',
    ARRAY['org.view','dashboard.view','locations.view'], TRUE),
 ('enterprise','employee','Employee','General employee',ARRAY['org.view'], TRUE),
 ('enterprise','it_security_officer','IT security officer','Read-only security monitoring and device list',
    ARRAY['org.view','dashboard.view','monitoring.view','devices.view','locations.view','policies.view','roles.view','users.view_pending'], FALSE),
 -- Other
 ('other','admin','Administrator','Full control of the organisation',
    ARRAY(SELECT key FROM permissions WHERE category <> 'hospital'), FALSE),
 ('other','employee','Employee','General member',ARRAY['org.view'], TRUE)
ON CONFLICT (organisation_type, role_key) DO NOTHING;

-- ------------------------------------------------------------
-- 4. Per-organisation roles, role permissions, extra role assignments
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    key VARCHAR(20) NOT NULL,
    display_name VARCHAR(80) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    self_registerable BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_roles_org_key UNIQUE (organisation_id, key),
    CONSTRAINT uq_roles_org_id UNIQUE (organisation_id, id),
    CONSTRAINT roles_key_format CHECK (key ~ '^[a-z][a-z0-9_]{1,19}$')
);

CREATE TABLE IF NOT EXISTS role_permissions (
    organisation_id UUID NOT NULL,
    role_id UUID NOT NULL,
    permission_key VARCHAR(60) NOT NULL REFERENCES permissions(key),
    PRIMARY KEY (role_id, permission_key),
    CONSTRAINT fk_role_permissions_role
        FOREIGN KEY (organisation_id, role_id)
        REFERENCES roles (organisation_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_roles (
    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    assigned_by UUID,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user
        FOREIGN KEY (organisation_id, user_id)
        REFERENCES users (organisation_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role
        FOREIGN KEY (organisation_id, role_id)
        REFERENCES roles (organisation_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_roles_org ON roles (organisation_id);
CREATE INDEX IF NOT EXISTS idx_role_permissions_org_role ON role_permissions (organisation_id, role_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_org_user ON user_roles (organisation_id, user_id);

-- ------------------------------------------------------------
-- 5. Seed function and trigger (new organisations get roles automatically)
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION seed_organisation_roles(p_org UUID, p_type TEXT)
RETURNS VOID AS $$
BEGIN
    INSERT INTO roles (organisation_id, key, display_name, description, is_system, self_registerable)
    SELECT p_org, t.role_key, t.display_name, t.description,
           (t.role_key = 'admin'), t.self_registerable
    FROM role_templates t
    WHERE t.organisation_type = p_type
    ON CONFLICT (organisation_id, key) DO NOTHING;

    INSERT INTO role_permissions (organisation_id, role_id, permission_key)
    SELECT r.organisation_id, r.id, perm
    FROM role_templates t
    JOIN roles r ON r.organisation_id = p_org AND r.key = t.role_key
    CROSS JOIN LATERAL unnest(t.permissions) AS perm
    WHERE t.organisation_type = p_type
      AND EXISTS (SELECT 1 FROM permissions p WHERE p.key = perm)
    ON CONFLICT DO NOTHING;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION organisations_seed_roles_trigger()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM seed_organisation_roles(NEW.id, NEW.organisation_type);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_organisations_seed_roles ON organisations;
CREATE TRIGGER trg_organisations_seed_roles
    AFTER INSERT ON organisations
    FOR EACH ROW EXECUTE FUNCTION organisations_seed_roles_trigger();

-- ------------------------------------------------------------
-- 6. Backfill existing organisations
-- ------------------------------------------------------------
DO $$
DECLARE org RECORD;
BEGIN
    FOR org IN SELECT id, organisation_type FROM organisations LOOP
        PERFORM seed_organisation_roles(org.id, org.organisation_type);
    END LOOP;
END $$;

-- Any existing user whose role key has no role row gets a ZERO-permission
-- role (fail closed) so nothing silently gains access.
INSERT INTO roles (organisation_id, key, display_name, description, is_system)
SELECT DISTINCT u.organisation_id, u.role, INITCAP(u.role),
       'Imported from existing users.role; no permissions until configured', FALSE
FROM users u
WHERE NOT EXISTS (
    SELECT 1 FROM roles r
    WHERE r.organisation_id = u.organisation_id AND r.key = u.role
);

-- ------------------------------------------------------------
-- 7. users.role: allow organisation-specific role keys
-- ------------------------------------------------------------
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_format_check;
ALTER TABLE users
    ADD CONSTRAINT users_role_format_check
    CHECK (role ~ '^[a-z][a-z0-9_]{1,19}$');

COMMIT;
