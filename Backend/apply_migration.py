"""Apply one SQL migration file to adaptivetrust_test (safe default).

Usage (from the Backend folder):
    python apply_migration.py ../Database/migrations/012_multi_organisation_rbac.sql

Reads connection settings from Backend/.env. Refuses to run on any database
other than adaptivetrust_test unless you pass --i-have-a-backup.
"""
import os
import sys
from pathlib import Path

if len(sys.argv) < 2:
    sys.exit("Usage: python apply_migration.py <migration.sql> [--i-have-a-backup]")

allow_main = "--i-have-a-backup" in sys.argv
if not allow_main:
    os.environ["DB_NAME"] = "adaptivetrust_test"

import psycopg  # noqa: E402
from database import get_connection  # noqa: E402

sql = Path(sys.argv[1]).read_text(encoding="utf-8")

with get_connection() as conn:
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("SELECT current_database()")
        name = cur.fetchone()[0]
        print(f"Connected to database: {name}")
        if name != "adaptivetrust_test" and not allow_main:
            sys.exit("Refusing: not adaptivetrust_test")
        try:
            cur.execute(sql)
        except psycopg.Error as error:
            sys.exit(f"Migration FAILED: {error}")
print("Migration applied OK")
