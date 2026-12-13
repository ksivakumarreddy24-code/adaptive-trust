import json
import os
import secrets
from typing import Any
from getpass import getpass
from pathlib import Path
from uuid import uuid4

from argon2 import PasswordHasher

os.environ["DB_NAME"] = "adaptivetrust_test"

from database import get_connection
from security import generate_device_keys


ORGANISATION_NAME = "AdaptiveTrust Hospital Demo"
SECRETS_FILE = Path(__file__).parent / "demo_secrets" / "hospital_demo_test.json"

password_hasher = PasswordHasher()


def ask_password(label):
    while True:
        password = getpass(f"Set password for {label}: ")

        if len(password) < 12:
            print("Use at least 12 characters.")
            continue

        confirmation = getpass("Confirm password: ")

        if password != confirmation:
            print("Passwords do not match. Try again.")
            continue

        return password


    # Create demo users only in the dedicated test database.
def main():
    if os.getenv("DB_NAME") != "adaptivetrust_test":
        raise RuntimeError(
            "Safety stop: this script may only run against adaptivetrust."
        )

    if SECRETS_FILE.exists():
        raise RuntimeError(
            f"{SECRETS_FILE} already exists. "
            "Do not run the seed script again."
        )

    print("\nCreate passwords for the three demo accounts.")
    admin_password = ask_password("Hospital Admin")
    doctor_password = ask_password("Doctor")
    nurse_password = ask_password("Nurse")

    organisation_id = uuid4()
    organisation_code = "AT-" + secrets.token_hex(5).upper()

    accounts: list[dict[str, Any]] = [
        {
            "name": "Hospital Administrator",
            "email": "admin@hospital-demo.test",
            "role": "admin",
            "password": admin_password,
            "device_name": "Hospital Admin Browser",
            "device_status": "active",
        },
        {
            "name": "Demo Doctor",
            "email": "doctor@hospital-demo.test",
            "role": "doctor",
            "password": doctor_password,
            "device_name": "Doctor Browser",
            "device_status": "pending",
        },
        {
            "name": "Demo Nurse",
            "email": "nurse@hospital-demo.test",
            "role": "nurse",
            "password": nurse_password,
            "device_name": "Nurse Browser",
            "device_status": "pending",
        },
    ]

    for account in accounts:
        account["user_id"] = uuid4()
        account["device_id"] = uuid4()
        account["keys"] = generate_device_keys()
        account["password_hash"] = password_hasher.hash(
            account["password"]
        )

    patients = [
        ("HOSP-001", "Aarav Sharma", 42, "Male", "Cardiology"),
        ("HOSP-002", "Ananya Rao", 35, "Female", "General Medicine"),
        ("HOSP-003", "Kabir Mehta", 58, "Male", "Orthopaedics"),
        ("HOSP-004", "Diya Nair", 27, "Female", "General Medicine"),
        ("HOSP-005", "Ishaan Reddy", 64, "Male", "Cardiology"),
        ("HOSP-006", "Meera Iyer", 49, "Female", "Neurology"),
    ]

    secrets_data = {
        "organisation_id": str(organisation_id),
        "organisation_code": organisation_code,
        "organisation_name": ORGANISATION_NAME,
        "accounts": [],
    }

    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT id FROM organisations WHERE name = %s",
                    (ORGANISATION_NAME,),
                )

                if cursor.fetchone():
                    raise RuntimeError(
                        "The demo organisation already exists. "
                        "Stopping to avoid duplicate seed data."
                    )

                cursor.execute(
                    """
                    INSERT INTO organisations (id, name, organisation_type, organisation_code)
                    VALUES (%s, %s, 'hospital', %s)
                    """,
                    (organisation_id, ORGANISATION_NAME, organisation_code),
                )

                for account in accounts:
                    cursor.execute(
                        """
                        INSERT INTO users (
                            id, organisation_id, full_name, email,
                            password_hash, role, is_active
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, TRUE)
                        """,
                        (
                            account["user_id"],
                            organisation_id,
                            account["name"],
                            account["email"],
                            account["password_hash"],
                            account["role"],
                        ),
                    )

                    cursor.execute(
                        """
                        INSERT INTO devices (
                            id, organisation_id, user_id, device_name,
                            device_type, public_key, status
                        )
                        VALUES (%s, %s, %s, %s, 'browser', %s, %s)
                        """,
                        (
                            account["device_id"],
                            organisation_id,
                            account["user_id"],
                            account["device_name"],
                            account["keys"]["public_key"],
                            account["device_status"],
                        ),
                    )

                    secrets_data["accounts"].append({
                        "name": account["name"],
                        "email": account["email"],
                        "role": account["role"],
                        "user_id": str(account["user_id"]),
                        "device_id": str(account["device_id"]),
                        "device_status": account["device_status"],
                        "private_key": account["keys"]["private_key"],
                    })

                patient_ids = []

                for patient in patients:
                    patient_id = uuid4()
                    patient_ids.append(patient_id)

                    cursor.execute(
                        """
                        INSERT INTO patients (
                            id, organisation_id, patient_code,
                            full_name, age, sex, department
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (patient_id, organisation_id, *patient),
                    )

                    for account in accounts:
                        if account["role"] in ("doctor", "nurse"):
                            cursor.execute(
                                """
                                INSERT INTO patient_assignments (
                                    organisation_id, patient_id, user_id
                                )
                                VALUES (%s, %s, %s)
                                """,
                                (
                                    organisation_id,
                                    patient_id,
                                    account["user_id"],
                                ),
                            )

                    records = [
                        (
                            "clinical_note",
                            "Fictional demo clinical note for dashboard testing.",
                            accounts[1]["user_id"],
                        ),
                        (
                            "diagnosis",
                            "Fictional demo diagnosis for demonstration only.",
                            accounts[1]["user_id"],
                        ),
                        (
                            "treatment",
                            "Fictional demo treatment plan for demonstration only.",
                            accounts[1]["user_id"],
                        ),
                        (
                            "nursing_observation",
                            "Fictional demo nursing observation.",
                            accounts[2]["user_id"],
                        ),
                        (
                            "care_instruction",
                            "Fictional demo care instruction.",
                            accounts[2]["user_id"],
                        ),
                    ]

                    cursor.executemany(
                        """
                        INSERT INTO patient_records (
                            organisation_id, patient_id,
                            record_type, content, created_by
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                organisation_id,
                                patient_id,
                                record_type,
                                content,
                                author_id,
                            )
                            for record_type, content, author_id in records
                        ],
                    )

        SECRETS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SECRETS_FILE.write_text(
            json.dumps(secrets_data, indent=2),
            encoding="utf-8",
        )

        print("\nDemo hospital created successfully.")
        print("Organisation ID:", organisation_id)
        print("Organisation code:", organisation_code)
        print("\nAccounts and devices:")

        for account in accounts:
            print(
                f"{account['role']}: {account['email']} | "
                f"Device ID: {account['device_id']} | "
                f"Device status: {account['device_status']}"
            )

        print("\nPrivate device keys saved locally in:")
        print(SECRETS_FILE)
        print("\nKeep this file private. Do not upload it to GitHub.")

    except Exception:
        print(
            "\nSeed failed. Check the error above before trying again. "
            "Do not rerun blindly."
        )
        raise


if __name__ == "__main__":
    main()
