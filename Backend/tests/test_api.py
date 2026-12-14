"""Comprehensive integration tests for the AdaptiveTrust FastAPI API.

IMPORTANT:
- These tests intentionally connect ONLY to adaptivetrust_test.
- The test organisation and its records are created automatically.
- Only records belonging to this test run are deleted during cleanup.
- Run from the Backend directory with: python -m pytest tests/test_api.py -v
"""

from __future__ import annotations

import base64
import os
from typing import Any, Generator
from uuid import UUID, uuid4

import psycopg
import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

# Set the database name BEFORE importing the application/database module.
# database.py loads the remaining connection settings from Backend/.env.
os.environ["DB_NAME"] = "adaptivetrust_test"

from database import get_connection  # noqa: E402
from main import app  # noqa: E402
from security import generate_device_keys, sign_challenge  # noqa: E402


TEST_PASSWORD = "AdaptiveTrust-Test-Password-2026!"
password_hasher = PasswordHasher()
@pytest.fixture(autouse=True)
def reset_test_rate_limits() -> None:
    """Keep rate-limit records isolated between API tests."""

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database()")
            current_database = cursor.fetchone()[0]

            if current_database != "adaptivetrust_test":
                pytest.fail(
                    "Safety stop: rate-limit cleanup is allowed "
                    "only in adaptivetrust_test."
                )

            cursor.execute("DELETE FROM login_rate_limits")


@pytest.fixture(scope="session")
def test_data() -> Generator[dict[str, Any], Any, Any]:
    """Create isolated test users/devices and clean them up after the suite."""

    # Safety guard: never allow this test suite to modify the real database.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database()")
            current_database = cursor.fetchone()[0]

            if current_database != "adaptivetrust_test":
                pytest.fail(
                    "Safety stop: tests must use adaptivetrust_test, "
                    f"but connected to {current_database!r}."
                )

            cursor.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_type = 'BASE TABLE'
                """
            )
            existing_tables = {row[0] for row in cursor.fetchall()}

            required_tables = {
                "organisations", "users", "devices", "sessions",
                "challenges", "security_events",
            }
            missing_tables = required_tables - existing_tables
            if missing_tables:
                pytest.fail(
                    "Test database schema is incomplete. Missing tables: "
                    + ", ".join(sorted(missing_tables))
                )

    organisation_id = uuid4()
    admin_user_id = uuid4()
    doctor_user_id = uuid4()
    inactive_user_id = uuid4()
    admin_device_id = uuid4()
    doctor_device_id = uuid4()

    admin_keys = generate_device_keys()
    doctor_keys = generate_device_keys()
    admin_email = f"admin-{organisation_id.hex[:12]}@adaptive.test"
    doctor_email = f"doctor-{organisation_id.hex[:12]}@adaptive.test"
    inactive_email = f"inactive-{organisation_id.hex[:12]}@adaptive.test"
    password_hash = password_hasher.hash(TEST_PASSWORD)

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO organisations (id, name, organisation_code)
                VALUES (
                    %s, %s,
                    'AT-TEST-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10))
                )
                """,
                (organisation_id, "AdaptiveTrust Automated Test Organisation"),
            )
            cursor.executemany(
                """
                INSERT INTO users (
                    id, organisation_id, full_name, email,
                    password_hash, role, is_active
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                [
                    (admin_user_id, organisation_id, "Test Admin", admin_email,
                     password_hash, "admin", True),
                    (doctor_user_id, organisation_id, "Test Doctor", doctor_email,
                     password_hash, "doctor", True),
                    (inactive_user_id, organisation_id, "Inactive User", inactive_email,
                     password_hash, "employee", False),
                ],
            )
            cursor.executemany(
                """
                INSERT INTO devices (
                    id, organisation_id, user_id, device_name,
                    device_type, public_key, status
                ) VALUES (%s, %s, %s, %s, %s, %s, 'active')
                """,
                [
                    (admin_device_id, organisation_id, admin_user_id,
                     "Pytest Admin Device", "browser", admin_keys["public_key"]),
                    (doctor_device_id, organisation_id, doctor_user_id,
                     "Pytest Doctor Device", "android", doctor_keys["public_key"]),
                ],
            )

    data = {
        "organisation_id": str(organisation_id),
        "admin_user_id": str(admin_user_id),
        "doctor_user_id": str(doctor_user_id),
        "inactive_user_id": str(inactive_user_id),
        "admin_device_id": str(admin_device_id),
        "doctor_device_id": str(doctor_device_id),
        "admin_email": admin_email,
        "doctor_email": doctor_email,
        "inactive_email": inactive_email,
        "admin_keys": admin_keys,
        "doctor_keys": doctor_keys,
    }

    yield data

    # Delete only this test run's organisation and its dependent records.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM challenges WHERE organisation_id = %s",
                (organisation_id,),
            )
            cursor.execute(
                "DELETE FROM security_events WHERE organisation_id = %s",
                (organisation_id,),
            )
            cursor.execute(
                "DELETE FROM sessions WHERE organisation_id = %s",
                (organisation_id,),
            )
            cursor.execute(
                "DELETE FROM devices WHERE organisation_id = %s",
                (organisation_id,),
            )
            cursor.execute(
                "DELETE FROM users WHERE organisation_id = %s",
                (organisation_id,),
            )
            cursor.execute(
                "DELETE FROM organisations WHERE id = %s",
                (organisation_id,),
            )


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """Provide an in-process HTTP client for the FastAPI application."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture

def login(test_data: dict[str, Any], client: TestClient):
    """Return a helper that creates a fresh login session for each test."""

    def _login(role: str = "admin") -> dict[str, Any]:
        if role == "admin":
            email = test_data["admin_email"]
            device_id = test_data["admin_device_id"]
        elif role == "doctor":
            email = test_data["doctor_email"]
            device_id = test_data["doctor_device_id"]
        else:
            raise ValueError("Test login role must be admin or doctor")

        response = client.post(
            "/auth/login",
            json={
                "organisation_id": test_data["organisation_id"],
                "email": email,
                "password": TEST_PASSWORD,
                "device_id": device_id,
            },
        )
        assert response.status_code == 200, response.text
        result = response.json()
        headers = {"Authorization": f"Bearer {result['session_token']}"}

        challenge_response = client.post(
            f"/sessions/{result['session_id']}/challenge",
            headers=headers,
        )
        assert challenge_response.status_code == 200, challenge_response.text
        nonce = challenge_response.json()["nonce"]
        private_key = test_data[f"{role}_keys"]["private_key"]
        signature = sign_challenge(private_key, nonce)
        verify_response = client.post(
            f"/sessions/{result['session_id']}/verify",
            headers=headers,
            json={"nonce": nonce, "signature": signature},
        )
        assert verify_response.status_code == 200, verify_response.text

        return {
            "token": result["session_token"],
            "session_id": result["session_id"],
            "headers": headers,
            "response": result,
        }

    return _login


# ---------------------------------------------------------------------------
# 1. Basic application and database health
# ---------------------------------------------------------------------------


def test_home_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["message"] == "Welcome to AdaptiveTrust"


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "AdaptiveTrust",
    }


def test_database_health_endpoint(client: TestClient) -> None:
    response = client.get("/db-health")
    assert response.status_code == 200
    assert response.json()["status"] == "connected"


# ---------------------------------------------------------------------------
# 2. Login and authentication
# ---------------------------------------------------------------------------


def test_admin_login_success(client: TestClient, test_data: dict[str, Any]) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["admin_email"],
            "password": TEST_PASSWORD,
            "device_id": test_data["admin_device_id"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["message"] == "Login successful"
    assert body["user"]["role"] == "admin"
    assert body["session_token"]
    assert body["session_id"]
    assert body["expires_at"]


def test_doctor_login_success(client: TestClient, test_data: dict[str, Any]) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["doctor_email"],
            "password": TEST_PASSWORD,
            "device_id": test_data["doctor_device_id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "doctor"


def test_login_rejects_wrong_password(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["admin_email"],
            "password": "WrongPassword123!",
            "device_id": test_data["admin_device_id"],
        },
    )
    assert response.status_code == 401


def test_login_rejects_unknown_user(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": "not-found@adaptive.test",
            "password": TEST_PASSWORD,
            "device_id": test_data["admin_device_id"],
        },
    )
    assert response.status_code == 401


def test_login_rejects_inactive_user(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["inactive_email"],
            "password": TEST_PASSWORD,
            "device_id": test_data["admin_device_id"],
        },
    )
    assert response.status_code == 401


def test_login_rejects_pending_or_wrong_device(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["admin_email"],
            "password": TEST_PASSWORD,
            "device_id": str(uuid4()),
        },
    )
    assert response.status_code == 403


def test_login_rejects_missing_fields(client: TestClient) -> None:
    response = client.post("/auth/login", json={"email": "bad@test.com"})
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# 3. Device registration and administration
# ---------------------------------------------------------------------------


def test_device_registration_creates_pending_device(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    keys = generate_device_keys()
    response = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": test_data["admin_user_id"],
            "device_name": "Pytest Newly Registered Device",
            "device_type": "browser",
            "public_key": keys["public_key"],
        },
        headers=admin["headers"],
    )
    assert response.status_code == 201
    assert response.json()["status"] == "pending"
    assert response.json()["device_id"]


def test_device_registration_rejects_invalid_public_key(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": test_data["admin_user_id"],
            "device_name": "Invalid Key Device",
            "device_type": "browser",
            "public_key": "not-a-valid-public-key",
        },
        headers=admin["headers"],
    )
    assert response.status_code == 422


def test_device_registration_rejects_unknown_user(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    keys = generate_device_keys()
    response = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": str(uuid4()),
            "device_name": "Unknown User Device",
            "device_type": "browser",
            "public_key": keys["public_key"],
        },
        headers=admin["headers"],
    )
    # Authenticated admin cannot register a device for an unknown user_id -
    # the server refuses because the body user_id does not match the
    # session's user_id (anti-cross-user attack).
    assert response.status_code == 403


def test_device_registration_requires_authentication(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    """The legacy /devices/register endpoint must require authentication."""
    keys = generate_device_keys()
    response = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": test_data["admin_user_id"],
            "device_name": "Unauthenticated Device",
            "device_type": "browser",
            "public_key": keys["public_key"],
        },
    )
    assert response.status_code == 401


def test_admin_can_list_devices(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.get(
        f"/organisations/{test_data['organisation_id']}/devices",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert any(row["device_id"] == test_data["admin_device_id"] for row in response.json())


def test_device_list_requires_authentication(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.get(f"/organisations/{test_data['organisation_id']}/devices")
    assert response.status_code == 401


def test_non_admin_cannot_list_devices(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    doctor = login("doctor")
    response = client.get(
        f"/organisations/{test_data['organisation_id']}/devices",
        headers=doctor["headers"],
    )
    assert response.status_code == 403


def test_admin_cannot_access_another_organisation(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.get(
        f"/organisations/{uuid4()}/devices",
        headers=admin["headers"],
    )
    assert response.status_code == 403


def test_admin_can_approve_pending_device(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    keys = generate_device_keys()
    registration = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": test_data["admin_user_id"],
            "device_name": "Device To Approve",
            "device_type": "browser",
            "public_key": keys["public_key"],
        },
        headers=admin["headers"],
    )
    assert registration.status_code == 201
    device_id = registration.json()["device_id"]

    response = client.post(
        f"/organisations/{test_data['organisation_id']}/devices/{device_id}/approve",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert response.json()["device_id"] == device_id


def test_approving_non_pending_device_returns_404(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        f"/organisations/{test_data['organisation_id']}/devices/{test_data['admin_device_id']}/approve",
        headers=admin["headers"],
    )
    assert response.status_code == 404


def test_admin_can_revoke_device_and_its_sessions(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    keys = generate_device_keys()
    registration = client.post(
        "/devices/register",
        json={
            "organisation_id": test_data["organisation_id"],
            "user_id": test_data["admin_user_id"],
            "device_name": "Device To Revoke",
            "device_type": "browser",
            "public_key": keys["public_key"],
        },
        headers=admin["headers"],
    )
    device_id = registration.json()["device_id"]
    admin = login("admin")
    approval = client.post(
        f"/organisations/{test_data['organisation_id']}/devices/{device_id}/approve",
        headers=admin["headers"],
    )
    assert approval.status_code == 200

    # Create a session on the device that will be revoked.
    login_response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["admin_email"],
            "password": TEST_PASSWORD,
            "device_id": device_id,
        },
    )
    assert login_response.status_code == 200

    new_admin_headers = {
        "Authorization": f"Bearer {login_response.json()['session_token']}"
    }

    # Verify the newly registered device before using its admin session.
    session_id = login_response.json()["session_id"]

    challenge_response = client.post(
        f"/sessions/{session_id}/challenge",
        headers=new_admin_headers,
    )
    assert challenge_response.status_code == 200, challenge_response.text

    nonce = challenge_response.json()["nonce"]
    signature = sign_challenge(keys["private_key"], nonce)

    verify_response = client.post(
        f"/sessions/{session_id}/verify",
        headers=new_admin_headers,
        json={"nonce": nonce, "signature": signature},
    )
    assert verify_response.status_code == 200, verify_response.text

    response = client.post(
        f"/organisations/{test_data['organisation_id']}/devices/{device_id}/revoke",
        headers=new_admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["sessions_revoked"] >= 1


def test_revoking_unknown_device_returns_404(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        f"/organisations/{test_data['organisation_id']}/devices/{uuid4()}/revoke",
        headers=admin["headers"],
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# 4. Session management
# ---------------------------------------------------------------------------


def test_user_can_view_own_sessions(client: TestClient, login) -> None:
    admin = login("admin")
    response = client.get("/sessions/me", headers=admin["headers"])
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert any(row["session_id"] == admin["session_id"] for row in response.json())


def test_sessions_endpoint_requires_authentication(client: TestClient) -> None:
    response = client.get("/sessions/me")
    assert response.status_code == 401


def test_user_can_revoke_own_session(client: TestClient, login) -> None:
    admin = login("admin")
    response = client.post(
        f"/sessions/{admin['session_id']}/revoke",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert response.json()["session_id"] == admin["session_id"]


def test_revoking_same_session_twice_returns_404(
    client: TestClient, login
) -> None:
    admin = login("admin")
    url = f"/sessions/{admin['session_id']}/revoke"
    first = client.post(url, headers=admin["headers"])
    assert first.status_code == 200
    second = client.post(url, headers=admin["headers"])
    assert second.status_code == 401  # The first revoke invalidates its token.


def test_user_cannot_revoke_another_users_session(
    client: TestClient, login
) -> None:
    admin = login("admin")
    doctor = login("doctor")
    response = client.post(
        f"/sessions/{doctor['session_id']}/revoke",
        headers=admin["headers"],
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# 5. Device challenge and cryptographic verification
# ---------------------------------------------------------------------------


def test_challenge_can_be_created_and_verified(
    client: TestClient, login, test_data: dict[str, Any]
) -> None:
    admin = login("admin")
    challenge_response = client.post(
        f"/sessions/{admin['session_id']}/challenge",
        headers=admin["headers"],
    )
    assert challenge_response.status_code == 200
    nonce = challenge_response.json()["nonce"]
    signature = sign_challenge(test_data["admin_keys"]["private_key"], nonce)

    verify_response = client.post(
        f"/sessions/{admin['session_id']}/verify",
        headers=admin["headers"],
        json={"nonce": nonce, "signature": signature},
    )
    assert verify_response.status_code == 200
    assert verify_response.json()["verified"] is True

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT device_verified_at FROM sessions WHERE id = %s",
                (admin["session_id"],),
            )
            verified_at = cursor.fetchone()[0]
    assert verified_at is not None


def test_challenge_replay_is_rejected(
    client: TestClient, login, test_data: dict[str, Any]
) -> None:
    admin = login("admin")
    challenge = client.post(
        f"/sessions/{admin['session_id']}/challenge",
        headers=admin["headers"],
    ).json()
    signature = sign_challenge(test_data["admin_keys"]["private_key"], challenge["nonce"])
    payload = {"nonce": challenge["nonce"], "signature": signature}
    url = f"/sessions/{admin['session_id']}/verify"

    first = client.post(url, headers=admin["headers"], json=payload)
    second = client.post(url, headers=admin["headers"], json=payload)
    assert first.status_code == 200
    assert second.status_code == 401


def test_challenge_rejects_wrong_signature(
    client: TestClient, login
) -> None:
    admin = login("admin")
    challenge = client.post(
        f"/sessions/{admin['session_id']}/challenge",
        headers=admin["headers"],
    ).json()
    # A validly shaped but unrelated 64-byte signature.
    wrong_signature = base64.b64encode(b"x" * 64).decode("ascii")
    response = client.post(
        f"/sessions/{admin['session_id']}/verify",
        headers=admin["headers"],
        json={"nonce": challenge["nonce"], "signature": wrong_signature},
    )
    assert response.status_code == 401


def test_challenge_rejects_invalid_signature_format(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.post(
        f"/sessions/{admin['session_id']}/verify",
        headers=admin["headers"],
        json={"nonce": "a-long-enough-test-nonce", "signature": "bad"},
    )
    assert response.status_code == 422


def test_challenge_requires_authentication(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.post(f"/sessions/{admin['session_id']}/challenge")
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# 6. Gateway risk evaluation
# ---------------------------------------------------------------------------


def test_gateway_allows_low_risk_request(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        "/gateway/evaluate",
        headers=admin["headers"],
        json={
            "organisation_id": test_data["organisation_id"],
            "session_id": admin["session_id"],
            "signals": {},
        },
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is True
    assert response.json()["decision"] == "allow"


def test_gateway_returns_step_up_for_high_risk(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        "/gateway/evaluate",
        headers=admin["headers"],
        json={
            "organisation_id": test_data["organisation_id"],
            "session_id": admin["session_id"],
            "signals": {
                "new_device": True,
                "unusual_location": True,
                "high_request_count": True,
                "sensitive_page_access": True,
            },
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "step_up"
    assert response.json()["allowed"] is False


def test_gateway_rejects_wrong_organisation(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.post(
        "/gateway/evaluate",
        headers=admin["headers"],
        json={
            "organisation_id": str(uuid4()),
            "session_id": admin["session_id"],
            "signals": {},
        },
    )
    assert response.status_code == 403


def test_gateway_rejects_wrong_session(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        "/gateway/evaluate",
        headers=admin["headers"],
        json={
            "organisation_id": test_data["organisation_id"],
            "session_id": str(uuid4()),
            "signals": {},
        },
    )
    assert response.status_code == 403


def test_gateway_rejects_non_boolean_signal(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.post(
        "/gateway/evaluate",
        headers=admin["headers"],
        json={
            "organisation_id": test_data["organisation_id"],
            "session_id": admin["session_id"],
            "signals": {"new_device": "maybe"},
        },
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# 7. Dashboard and security events
# ---------------------------------------------------------------------------


def test_admin_can_view_dashboard_summary(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.get(
        f"/dashboard/{test_data['organisation_id']}/summary",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    body = response.json()
    assert "sessions" in body
    assert "devices" in body
    assert "security_events_last_24_hours" in body


def test_admin_can_view_dashboard_events(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    admin = login("admin")
    response = client.get(
        f"/dashboard/{test_data['organisation_id']}/events?limit=10",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_doctor_cannot_view_dashboard(
    client: TestClient, test_data: dict[str, Any], login
) -> None:
    doctor = login("doctor")
    response = client.get(
        f"/dashboard/{test_data['organisation_id']}/summary",
        headers=doctor["headers"],
    )
    assert response.status_code == 403


def test_dashboard_requires_authentication(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.get(
        f"/dashboard/{test_data['organisation_id']}/summary"
    )
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# 8. Demonstration scenarios
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario", "expected_decision"),
    [
        ("normal", "allow"),
        ("suspicious", "step_up"),
        ("high_risk", "restrict"),
    ],
)
def test_demo_scenarios(
    client: TestClient,
    test_data: dict[str, Any],
    login,
    scenario: str,
    expected_decision: str,
) -> None:
    admin = login("admin")
    response = client.post(
        f"/demo/{scenario}",
        params={"session_id": admin["session_id"]},
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert response.json()["scenario"] == scenario
    assert response.json()["gateway_result"]["decision"] == expected_decision


def test_demo_rejects_unknown_scenario(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.post(
        "/demo/not-a-real-scenario",
        params={"session_id": admin["session_id"]},
        headers=admin["headers"],
    )
    assert response.status_code == 400


def test_doctor_cannot_run_admin_demo(
    client: TestClient, login
) -> None:
    doctor = login("doctor")
    response = client.post(
        "/demo/normal",
        params={"session_id": doctor["session_id"]},
        headers=doctor["headers"],
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# 9. Protected hospital application route and middleware
# ---------------------------------------------------------------------------


def test_protected_records_require_authentication(client: TestClient) -> None:
    response = client.get("/protected/hospital-records")
    assert response.status_code == 401


def test_protected_records_reject_invalid_token(client: TestClient) -> None:
    response = client.get(
        "/protected/hospital-records",
        headers={"Authorization": "Bearer definitely-invalid-token"},
    )
    assert response.status_code == 401


def test_protected_records_reject_unverified_device_session(
    client: TestClient, test_data: dict[str, Any]
) -> None:
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": test_data["organisation_id"],
            "email": test_data["admin_email"],
            "password": TEST_PASSWORD,
            "device_id": test_data["admin_device_id"],
        },
    )
    assert response.status_code == 200, response.text
    session_token = response.json()["session_token"]

    protected = client.get(
        "/protected/hospital-records",
        headers={"Authorization": f"Bearer {session_token}"},
    )
    assert protected.status_code == 401
    assert "Device proof required" in protected.json()["detail"]

    # Other authenticated API routes must also reject an unverified session.
    sessions_response = client.get(
        "/sessions/me",
        headers={"Authorization": f"Bearer {session_token}"},
    )
    assert sessions_response.status_code == 401
    assert "Device proof required" in sessions_response.json()["detail"]


def test_protected_records_allow_valid_session(
    client: TestClient, login
) -> None:
    admin = login("admin")
    response = client.get(
        "/protected/hospital-records",
        headers=admin["headers"],
    )
    assert response.status_code == 200
    assert response.json()["application"] == "Demo Hospital Records"
    assert isinstance(response.json()["records"], list)


def test_protected_records_reject_revoked_session(
    client: TestClient, login
) -> None:
    admin = login("admin")
    revoke_response = client.post(
        f"/sessions/{admin['session_id']}/revoke",
        headers=admin["headers"],
    )
    assert revoke_response.status_code == 200

    response = client.get(
        "/protected/hospital-records",
        headers=admin["headers"],
    )
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# 10. Request validation and documentation endpoints
# ---------------------------------------------------------------------------


def test_invalid_uuid_path_returns_422(client: TestClient, login) -> None:
    admin = login("admin")
    response = client.get(
        "/organisations/not-a-uuid/devices",
        headers=admin["headers"],
    )
    assert response.status_code == 422


def test_openapi_documentation_is_available(client: TestClient) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert response.json()["info"]["title"] == "AdaptiveTrust API"


# ---------------------------------------------------------------------------
# 11. Security monitoring API tests
# ---------------------------------------------------------------------------

def insert_monitoring_event(
    organisation_id: str,
    user_id: str,
    device_id: str,
    session_id: str,
    decision: str,
    event_type: str = "monitoring_test",
    risk_score: int = 50,
) -> None:
    """Insert a test security event for monitoring API tests."""

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO security_events (
                    organisation_id,
                    user_id,
                    device_id,
                    session_id,
                    event_type,
                    risk_score,
                    decision,
                    details
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    '{"triggered_signals":["test_signal"]}'::jsonb
                )
                """,
                (
                    organisation_id,
                    user_id,
                    device_id,
                    session_id,
                    event_type,
                    risk_score,
                    decision,
                ),
            )


def test_admin_can_access_monitoring_events(
    client: TestClient, login, test_data
) -> None:
    admin = login("admin")

    insert_monitoring_event(
        test_data["organisation_id"],
        test_data["admin_user_id"],
        test_data["admin_device_id"],
        admin["session_id"],
        "monitor",
    )

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/events",
        headers=admin["headers"],
    )

    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert any(
        event["event_type"] == "monitoring_test"
        for event in response.json()
    )


def test_doctor_cannot_access_monitoring(
    client: TestClient, login, test_data
) -> None:
    doctor = login("doctor")

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/events",
        headers=doctor["headers"],
    )

    assert response.status_code == 403


def test_admin_cannot_access_another_organisation_monitoring(
    client: TestClient, login
) -> None:
    admin = login("admin")
    another_organisation = str(uuid4())

    response = client.get(
        f"/monitoring/{another_organisation}/events",
        headers=admin["headers"],
    )

    assert response.status_code == 403


def test_monitoring_analytics_returns_correct_counts(
    client: TestClient, login, test_data
) -> None:
    admin = login("admin")

    insert_monitoring_event(
        test_data["organisation_id"],
        test_data["admin_user_id"],
        test_data["admin_device_id"],
        admin["session_id"],
        "monitor",
    )

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/analytics",
        headers=admin["headers"],
    )

    assert response.status_code == 200
    result = response.json()
    assert result["total_events"] >= 1
    assert result["decisions"]["monitor"] >= 1


def test_monitoring_alerts_detect_repeated_denials(
    client: TestClient, login, test_data
) -> None:
    admin = login("admin")

    for _ in range(3):
        insert_monitoring_event(
            test_data["organisation_id"],
            test_data["admin_user_id"],
            test_data["admin_device_id"],
            admin["session_id"],
            "deny",
            event_type="repeated_denial_test",
        )

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/alerts",
        headers=admin["headers"],
    )

    assert response.status_code == 200
    result = response.json()

    assert result["alert_count"] >= 1
    assert any(
        alert["alert_type"] == "repeated_access_denials"
        for alert in result["alerts"]
    )


def test_monitoring_rejects_invalid_time_range(
    client: TestClient, login, test_data
) -> None:
    admin = login("admin")

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/analytics",
        params={"since_hours": 0},
        headers=admin["headers"],
    )

    assert response.status_code == 422


def test_monitoring_rejects_invalid_pagination(
    client: TestClient, login, test_data
) -> None:
    admin = login("admin")

    response = client.get(
        f"/monitoring/{test_data['organisation_id']}/events",
        params={"limit": 101},
        headers=admin["headers"],
    )

    assert response.status_code == 422
