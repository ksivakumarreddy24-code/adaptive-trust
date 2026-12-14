"""Integration tests for the Platform Super Admin + organisation onboarding flow.

IMPORTANT:
- These tests intentionally connect ONLY to adaptivetrust_test.
- They exercise the onboarding router endpoints: platform bootstrap, login,
  organisation application submission/approval, invitation acceptance,
  organisation suspend/reactivate, and lookup by code.
- The platform-admin bootstrap secret is set in-process BEFORE importing main.
- Run from the Backend directory with: python -m pytest tests/test_onboarding.py -v
"""

from __future__ import annotations

import os
from typing import Any, Generator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

# Set the database name AND the bootstrap secret BEFORE importing the
# application/database module so every connection points at the test DB and
# the bootstrap endpoint has a known valid secret to compare against.
os.environ["DB_NAME"] = "adaptivetrust_test"
os.environ["PLATFORM_ADMIN_BOOTSTRAP_SECRET"] = "x" * 40

import onboarding  # noqa: E402
from database import get_connection  # noqa: E402
from main import app  # noqa: E402
from security import generate_device_keys  # noqa: E402


PLATFORM_PASSWORD = "PlatformAdmin-Test-Password-2026!"
FIRST_ADMIN_PASSWORD = "FirstAdmin-Test-Password-2026!"

# Organisation IDs created via the approve endpoint during this session.
# Cleaned up once at session teardown.
_CREATED_ORG_IDS: list[str] = []


def _ensure_test_database() -> None:
    """Refuse to operate on anything other than adaptivetrust_test."""
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            current_database = cur.fetchone()[0]
            if current_database != "adaptivetrust_test":
                pytest.fail(
                    "Safety stop: onboarding tests must use adaptivetrust_test, "
                    f"but connected to {current_database!r}."
                )


def _wipe_platform_admin_tables() -> None:
    """Delete every platform-admin row created by the bootstrap endpoint."""
    _ensure_test_database()
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            current_database = cur.fetchone()[0]
            assert current_database == "adaptivetrust_test"
            cur.execute("DELETE FROM platform_admin_security_events")
            cur.execute("DELETE FROM platform_admin_sessions")
            cur.execute("TRUNCATE TABLE platform_admins RESTART IDENTITY CASCADE")


@pytest.fixture(scope="session", autouse=True)
def _onboarding_session_cleanup() -> Generator[None, None, None]:
    """Wipe all onboarding-related rows at the end of the test session."""
    _ensure_test_database()
    yield
    _ensure_test_database()
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            current_database = cur.fetchone()[0]
            assert current_database == "adaptivetrust_test"
            # Delete tenant data created through the approve endpoint, in
            # dependency order so foreign keys do not block cleanup.
            for org_id in list(_CREATED_ORG_IDS):
                cur.execute(
                    "DELETE FROM security_events WHERE organisation_id=%s",
                    (org_id,),
                )
                cur.execute(
                    "DELETE FROM sessions WHERE organisation_id=%s",
                    (org_id,),
                )
                cur.execute(
                    "DELETE FROM devices WHERE organisation_id=%s",
                    (org_id,),
                )
                cur.execute(
                    "DELETE FROM users WHERE organisation_id=%s",
                    (org_id,),
                )
                cur.execute(
                    "DELETE FROM organisation_invitations WHERE organisation_id=%s",
                    (org_id,),
                )
                cur.execute(
                    "DELETE FROM organisations WHERE id=%s",
                    (org_id,),
                )
            # Application rows are global (not org-scoped), wipe them all.
            cur.execute("DELETE FROM organisation_applications")
            _CREATED_ORG_IDS.clear()
            cur.execute("DELETE FROM platform_admin_security_events")
            cur.execute("DELETE FROM platform_admin_sessions")
            cur.execute("DELETE FROM platform_admins")


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """Provide an in-process HTTP client for the FastAPI application."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def platform_admin(client: TestClient) -> dict[str, Any]:
    """Bootstrap a platform super admin, log in, and clean up afterwards.

    Each test that depends on this fixture gets a freshly-bootstrapped
    platform admin. Teardown wipes the platform_admins table (which only
    ever holds at most one bootstrap admin) so subsequent tests can
    re-bootstrap cleanly.
    """
    _wipe_platform_admin_tables()

    email = f"platform-admin-{uuid4().hex[:12]}@adaptive.test"
    response = client.post(
        "/platform/bootstrap",
        json={
            "bootstrap_secret": "x" * 40,
            "full_name": "Test Platform Admin",
            "email": email,
            "password": PLATFORM_PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    admin_id = response.json()["admin_id"]

    login_resp = client.post(
        "/platform/login",
        json={"email": email, "password": PLATFORM_PASSWORD},
    )
    assert login_resp.status_code == 200, login_resp.text
    token = login_resp.json()["access_token"]

    yield {
        "admin_id": admin_id,
        "email": email,
        "password": PLATFORM_PASSWORD,
        "token": token,
        "headers": {"Authorization": f"Bearer {token}"},
    }

    _wipe_platform_admin_tables()


def _submit_application(client: TestClient) -> dict[str, Any]:
    """Submit a valid organisation application and return the parsed response."""
    unique = uuid4().hex[:12]
    response = client.post(
        "/organisations/apply",
        json={
            "organisation_name": f"Test Org {unique}",
            "organisation_type": "hospital",
            "official_email": f"official-{unique}@adaptive.test",
            "domain": f"test-{unique}.org",
            "contact_name": f"Contact {unique}",
            "contact_phone": "+15555550100",
            "address": "1 Test Street",
            "city": "Testville",
            "country": "Testland",
            "website": f"https://test-{unique}.org",
            "first_admin_name": f"First Admin {unique}",
            "first_admin_email": f"firstadmin-{unique}@adaptive.test",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _approve_and_capture_token(
    client: TestClient,
    headers: dict[str, str],
    application_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    """Approve an application and capture the invitation token via patched email send.

    The onboarding router sends the invitation link by email; in tests we
    replace ``_send_invitation_email`` with a no-op that records the URL so
    we can recover the raw token (which is never returned to the caller).
    """
    captured: dict[str, str] = {}

    def fake_send(
        to_email: str,
        full_name: str,
        organisation_name: str,
        invitation_url: str,
    ) -> None:
        captured["invitation_url"] = invitation_url

    monkeypatch.setattr(onboarding, "_send_invitation_email", fake_send)

    response = client.post(
        f"/platform/applications/{application_id}/approve",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()

    invitation_url = captured.get("invitation_url", "")
    # URL shape: <frontend>/accept-invitation#token=<raw_token>
    token = ""
    if "token=" in invitation_url:
        token = invitation_url.split("token=", 1)[1]
    assert token, f"Invitation token not captured from URL: {invitation_url!r}"

    _CREATED_ORG_IDS.append(body["organisation_id"])

    return {**body, "invitation_token": token}


# ---------------------------------------------------------------------------
# 1. Platform bootstrap
# ---------------------------------------------------------------------------


def test_platform_bootstrap_requires_secret(client: TestClient) -> None:
    """POST /platform/bootstrap with an invalid secret returns 403."""
    _wipe_platform_admin_tables()
    try:
        response = client.post(
            "/platform/bootstrap",
            json={
                # 40 chars (passes Pydantic min_length=32) but the wrong value,
                # so the handler's hmac.compare_digest check fails -> 403.
                "bootstrap_secret": "y" * 40,
                "full_name": "Unauthorised Bootstrap",
                "email": "unauthorised@adaptive.test",
                "password": "SomeTestPassword-123!",
            },
        )
        assert response.status_code == 403, response.text
    finally:
        _wipe_platform_admin_tables()


def test_platform_bootstrap_creates_admin(client: TestClient) -> None:
    """With a valid 32+ char secret, bootstrap creates a platform admin.

    Idempotent: a second call returns 409 because the admin already exists.
    """
    _wipe_platform_admin_tables()
    try:
        email = f"bootstrap-{uuid4().hex[:12]}@adaptive.test"
        body = {
            "bootstrap_secret": "x" * 40,
            "full_name": "Platform Bootstrap Admin",
            "email": email,
            "password": "BootstrapAdmin-Test-2026!",
        }
        first = client.post("/platform/bootstrap", json=body)
        assert first.status_code == 201, first.text
        assert first.json()["admin_id"]

        second = client.post("/platform/bootstrap", json=body)
        assert second.status_code == 409, second.text
    finally:
        _wipe_platform_admin_tables()


# ---------------------------------------------------------------------------
# 2. Platform login
# ---------------------------------------------------------------------------


def test_platform_login_with_correct_password(
    client: TestClient, platform_admin: dict[str, Any],
) -> None:
    """POST /platform/login with correct credentials returns access_token."""
    response = client.post(
        "/platform/login",
        json={
            "email": platform_admin["email"],
            "password": platform_admin["password"],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["access_token"]
    assert body["token_type"] == "bearer"


def test_platform_login_with_wrong_password(
    client: TestClient, platform_admin: dict[str, Any],
) -> None:
    """POST /platform/login with the wrong password returns 401."""
    response = client.post(
        "/platform/login",
        json={
            "email": platform_admin["email"],
            "password": "WrongPassword-123!",
        },
    )
    assert response.status_code == 401, response.text


# ---------------------------------------------------------------------------
# 3. Platform applications
# ---------------------------------------------------------------------------


def test_platform_applications_require_auth(client: TestClient) -> None:
    """GET /platform/applications without Authorization returns 401."""
    response = client.get("/platform/applications")
    assert response.status_code == 401, response.text


# ---------------------------------------------------------------------------
# 4. Organisation application submission
# ---------------------------------------------------------------------------


def test_organisation_application_submission(client: TestClient) -> None:
    """POST /organisations/apply with valid data returns 201 with application_id and status=pending."""
    body = _submit_application(client)
    assert body["application_id"]
    assert body["status"] == "pending"


def test_organisation_application_rejects_duplicate_email(client: TestClient) -> None:
    """A second submission with the same official_email returns 409."""
    unique = uuid4().hex[:12]
    payload = {
        "organisation_name": f"Dupe Org {unique}",
        "organisation_type": "hospital",
        "official_email": f"dupe-{unique}@adaptive.test",
        "domain": f"dupe-{unique}.org",
        "contact_name": f"Contact {unique}",
        "first_admin_name": f"Admin {unique}",
        "first_admin_email": f"admin-{unique}@adaptive.test",
    }
    first = client.post("/organisations/apply", json=payload)
    assert first.status_code == 201, first.text

    second = client.post("/organisations/apply", json=payload)
    assert second.status_code == 409, second.text


# ---------------------------------------------------------------------------
# 5. Application approval
# ---------------------------------------------------------------------------


def test_application_approval_generates_org_code(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Platform admin approves; response includes organisation_code starting with 'AT-' and a valid UUID organisation_id."""
    application = _submit_application(client)
    result = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    assert result["organisation_code"].startswith("AT-"), result
    # Validate organisation_id is a parseable UUID.
    UUID(result["organisation_id"])


def test_application_approval_rejects_already_approved(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Approving an already-approved application returns 404."""
    application = _submit_application(client)
    _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    # Second approval: status is no longer 'pending', so the FOR UPDATE row
    # lookup returns None and the handler raises 404.
    response = client.post(
        f"/platform/applications/{application['application_id']}/approve",
        headers=platform_admin["headers"],
    )
    assert response.status_code == 404, response.text


# ---------------------------------------------------------------------------
# 6. Invitation acceptance
# ---------------------------------------------------------------------------


def test_invitation_acceptance_creates_first_admin(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /organisations/invitations/accept with valid token+password+public_key returns 201 with role=admin and an active device_id."""
    application = _submit_application(client)
    approval = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    keys = generate_device_keys()

    response = client.post(
        "/organisations/invitations/accept",
        json={
            "token": approval["invitation_token"],
            "password": FIRST_ADMIN_PASSWORD,
            "public_key": keys["public_key"],
            "device_name": "First Admin Browser",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["device_id"]

    # Verify the created user actually has the admin role.
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT role FROM users WHERE id=%s", (body["user_id"],))
            row = cur.fetchone()
            assert row is not None, "First admin user was not created"
            assert row[0] == "admin"


def test_invitation_rejects_invalid_token(client: TestClient) -> None:
    """Wrong token returns 400."""
    keys = generate_device_keys()
    response = client.post(
        "/organisations/invitations/accept",
        json={
            # 48 chars: passes Pydantic min_length=32 but no invitation matches.
            "token": "a" * 48,
            "password": FIRST_ADMIN_PASSWORD,
            "public_key": keys["public_key"],
            "device_name": "Bad Token Browser",
        },
    )
    assert response.status_code == 400, response.text


def test_invitation_is_single_use(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Second acceptance with the same token returns 400."""
    application = _submit_application(client)
    approval = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    keys = generate_device_keys()

    first = client.post(
        "/organisations/invitations/accept",
        json={
            "token": approval["invitation_token"],
            "password": FIRST_ADMIN_PASSWORD,
            "public_key": keys["public_key"],
            "device_name": "First Acceptance Browser",
        },
    )
    assert first.status_code == 201, first.text

    second = client.post(
        "/organisations/invitations/accept",
        json={
            "token": approval["invitation_token"],
            "password": FIRST_ADMIN_PASSWORD,
            "public_key": keys["public_key"],
            "device_name": "Second Acceptance Browser",
        },
    )
    assert second.status_code == 400, second.text


def test_first_admin_device_is_active(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The device created during invitation acceptance has status='active' (no circular approval)."""
    application = _submit_application(client)
    approval = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    keys = generate_device_keys()

    response = client.post(
        "/organisations/invitations/accept",
        json={
            "token": approval["invitation_token"],
            "password": FIRST_ADMIN_PASSWORD,
            "public_key": keys["public_key"],
            "device_name": "Active First Device",
        },
    )
    assert response.status_code == 201, response.text
    device_id = response.json()["device_id"]

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT status FROM devices WHERE id=%s", (device_id,))
            row = cur.fetchone()
            assert row is not None, "First admin device was not created"
            assert row[0] == "active"


# ---------------------------------------------------------------------------
# 7. Organisation status management
# ---------------------------------------------------------------------------


def test_organisation_status_suspend_reactivate(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Platform admin can suspend and reactivate an organisation."""
    application = _submit_application(client)
    approval = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    org_id = approval["organisation_id"]

    suspend = client.post(
        f"/platform/organisations/{org_id}/status",
        params={"active": False},
        headers=platform_admin["headers"],
    )
    assert suspend.status_code == 200, suspend.text

    reactivate = client.post(
        f"/platform/organisations/{org_id}/status",
        params={"active": True},
        headers=platform_admin["headers"],
    )
    assert reactivate.status_code == 200, reactivate.text


# ---------------------------------------------------------------------------
# 8. Organisation lookup
# ---------------------------------------------------------------------------


def test_organisation_lookup_by_code(
    client: TestClient,
    platform_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /organisations/lookup/{code} returns the org."""
    application = _submit_application(client)
    approval = _approve_and_capture_token(
        client, platform_admin["headers"], application["application_id"], monkeypatch,
    )
    code = approval["organisation_code"]

    response = client.get(f"/organisations/lookup/{code}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["organisation_id"] == approval["organisation_id"]
    assert body["organisation_name"]
