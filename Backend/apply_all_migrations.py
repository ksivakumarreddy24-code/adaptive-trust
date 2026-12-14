"""Apply schema.sql + all 16 migrations to the adaptivetrust_test database.

Usage (from the Backend directory):
    python apply_all_migrations.py

This script reads DB_* from Backend/.env, connects to adaptivetrust_test,
and applies schema.sql + migrations 001-016 in order. Safe to re-run —
all migrations use IF NOT EXISTS.

SAFETY: refuses to run against any database named "adaptivetrust"
(the main dev database). Only runs against "adaptivetrust_test".
"""
import os
import sys
from pathlib import Path

# Force the test database BEFORE importing database module
os.environ["DB_NAME"] = "adaptivetrust_test"

# Load .env without requiring the optional python-dotenv package.
env_path = Path(__file__).parent / ".env"
if env_path.exists():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        if separator and key.strip():
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            os.environ.setdefault(key.strip(), value)

import psycopg
from database import get_connection

# Safety check
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_DIR = PROJECT_ROOT / "Database"

SCHEMA_FILE = DB_DIR / "schema.sql"
MIGRATIONS_DIR = DB_DIR / "migrations"

# All 16 migrations in order
MIGRATIONS = [
    "001_add_request_metadata.sql",
    "002_login_rate_limits.sql",
    "003_add_mfa.sql",
    "004_add_location_metadata.sql",
    "005_add_hospital_patients.sql",
    "006_add_location_hierarchy_and_history.sql",
    "007_organisation_security_policies.sql",
    "008_add_device_email_otps.sql",
    "009_add_city_to_location_observations.sql",
    "010_add_building_coordinates.sql",
    "011_enforce_session_device_proof.sql",
    "012_multi_organisation_rbac.sql",
    "013_organisation_onboarding.sql",
    "014_organisation_domain_status.sql",
    "015_user_access_rejection.sql",
    "016_password_reset_and_public_rate_limits.sql",
    "017_pre_auth_security_events.sql",
]


def run_sql_file(conn, filepath: Path):
    sql = filepath.read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(sql)
    conn.commit()


def main():
    # Verify we're connecting to the test database
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            db_name = cur.fetchone()[0]

        if db_name != "adaptivetrust_test":
            print(f"SAFETY STOP: connected to '{db_name}', not 'adaptivetrust_test'.")
            print("This script only runs against the test database.")
            sys.exit(1)

        print(f"Connected to: {db_name}")

        # Step 1: Apply schema.sql
        print(f"\nApplying {SCHEMA_FILE.name}...")
        try:
            run_sql_file(conn, SCHEMA_FILE)
            print("  OK")
        except Exception as e:
            conn.rollback()
            print(f"  (may already exist) {e}")

        # Step 2: Apply all 16 migrations in order
        for migration_name in MIGRATIONS:
            migration_path = MIGRATIONS_DIR / migration_name
            if not migration_path.exists():
                print(f"\nMISSING: {migration_name} — file not found at {migration_path}")
                sys.exit(1)
            print(f"\nApplying {migration_name}...")
            try:
                run_sql_file(conn, migration_path)
                print("  OK")
            except Exception as e:
                conn.rollback()
                print(f"  (may already be applied) {type(e).__name__}: {str(e)[:120]}")

        # Verify key tables/columns exist
        print("\n=== Verification ===")
        with conn.cursor() as cur:
            # Check organisation_applications.domain (migration 014)
            cur.execute("""
                SELECT column_name FROM information_schema.columns
                WHERE table_name = 'organisation_applications' AND column_name = 'domain'
            """)
            has_domain = cur.fetchone() is not None
            print(f"  organisation_applications.domain: {'EXISTS' if has_domain else 'MISSING'}")

            # Check organisations.is_active (migration 014)
            cur.execute("""
                SELECT column_name FROM information_schema.columns
                WHERE table_name = 'organisations' AND column_name = 'is_active'
            """)
            has_is_active = cur.fetchone() is not None
            print(f"  organisations.is_active: {'EXISTS' if has_is_active else 'MISSING'}")

            # Check platform_admin_security_events (migration 016)
            cur.execute("""
                SELECT table_name FROM information_schema.tables
                WHERE table_name = 'platform_admin_security_events'
            """)
            has_platform_events = cur.fetchone() is not None
            print(f"  platform_admin_security_events table: {'EXISTS' if has_platform_events else 'MISSING'}")

            # Check ml_model_runs (migration 016)
            cur.execute("""
                SELECT table_name FROM information_schema.tables
                WHERE table_name = 'ml_model_runs'
            """)
            has_ml_runs = cur.fetchone() is not None
            print(f"  ml_model_runs table: {'EXISTS' if has_ml_runs else 'MISSING'}")

            # Count total tables
            cur.execute("""
                SELECT count(*) FROM information_schema.tables
                WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
            """)
            table_count = cur.fetchone()[0]
            print(f"  Total tables in database: {table_count}")

    print("\nDone. You can now run: python -m pytest tests/test_onboarding.py -v")


if __name__ == "__main__":
    main()
