-- Rollback for 012_multi_organisation_rbac.sql
-- WARNING: this removes all custom roles and permission configuration.
-- BEFORE running: make sure every users.role is one of
--   admin, doctor, nurse, employee
-- (check with: SELECT DISTINCT role FROM users;)
-- otherwise restoring the old CHECK constraint will fail.
-- Take a database backup first. Run on adaptivetrust_test before anything else.

BEGIN;

DROP TRIGGER IF EXISTS trg_organisations_seed_roles ON organisations;
DROP FUNCTION IF EXISTS organisations_seed_roles_trigger();
DROP FUNCTION IF EXISTS seed_organisation_roles(UUID, TEXT);

DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS role_templates;
DROP TABLE IF EXISTS permissions;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_format_check;
ALTER TABLE users
    ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'doctor', 'nurse', 'employee'));

ALTER TABLE organisations DROP CONSTRAINT IF EXISTS organisations_type_check;
ALTER TABLE organisations DROP CONSTRAINT IF EXISTS organisations_theme_check;
ALTER TABLE organisations
    DROP COLUMN IF EXISTS organisation_type,
    DROP COLUMN IF EXISTS branding,
    DROP COLUMN IF EXISTS default_theme;

COMMIT;
