from getpass import getpass
from argon2 import PasswordHasher
from dotenv import load_dotenv
from database import get_connection

load_dotenv(".env")

email = "k.sivakumarreddy24+admin@gmail.com"
org_id = "6b529f88-0210-4440-ab99-3083be3a0e07"
password = getpass("Enter admin password: ")

conn = get_connection()
try:
    with conn.cursor() as cur:
        cur.execute(
            """SELECT role, is_active, password_hash
               FROM users
               WHERE organisation_id = %s AND LOWER(email) = LOWER(%s)""",
            (org_id, email),
        )
        row = cur.fetchone()

    if not row:
        print("Admin account: NOT FOUND")
    else:
        try:
            valid = PasswordHasher().verify(row[2], password)
        except Exception:
            valid = False

        print("Role:", row[0])
        print("Active:", row[1])
        print("Password matches:", valid)
finally:
    conn.close()
