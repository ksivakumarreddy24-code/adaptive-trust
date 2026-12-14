"""RBAC, permission-boundary and cross-organisation isolation tests.

IMPORTANT:
- These tests connect ONLY to adaptivetrust_test.
- Every organisation created here is deleted again at the end of the run.
- Run from the Backend directory:  python -m pytest tests/test_rbac.py -v
"""

from __future__ import annotations

import os
from typing import Any, Generator
from uuid import UUID, uuid4

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

# Must be set BEFORE importing the application/database module.
os.environ["DB_NAME"] = "adaptivetrust_test"

from database import get_connection  # noqa: E402
from main import app  # noqa: E402
from security import generate_device_keys, sign_challenge  # noqa: E402

PASSWORD = "AdaptiveTrust-Test-Password-2026!"
hasher = PasswordHasher()
PASSWORD_HASH = hasher.hash(PASSWORD)


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def _assert_test_database(cursor: Any) -> None:
    cursor.execute("SELECT current_database()")
    name = cursor.fetchone()[0]
    if name != "adaptivetrust_test":
        pytest.fail(f"Safety stop: connected to {name!r}, not adaptivetrust_test")


def make_org(org_type: str, label: str) -> dict[str, Any]:
    org_id = uuid4()
    with get_connection() as connection:
        with connection.cursor() as cursor:
            _assert_test_database(cursor)
            cursor.execute(
                """
                INSERT INTO organisations (
                    id, name, organisation_type, organisation_code
                )
                VALUES (
                    %s, %s, %s,
                    'AT-TEST-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10))
                )
                """,
                (org_id, f"RBAC Test {label}", org_type),
            )
    return {"id": org_id, "type": org_type, "users": {}}


def add_user(
    org: dict[str, Any],
    label: str,
    role: str,
    active: bool = True,
) -> dict[str, Any]:
    user_id, device_id = uuid4(), uuid4()
    keys = generate_device_keys()
    email = f"{label}-{org['id'].hex[:10]}-{user_id.hex[:6]}@rbac.test"
    with get_connection() as connection:
        with connection.cursor() as cursor:
            _assert_test_database(cursor)
            cursor.execute(
                """
                INSERT INTO users (id, organisation_id, full_name, email,
                                   password_hash, role, is_active, access_status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (user_id, org["id"], f"RBAC {label}", email,
                 PASSWORD_HASH, role, active, 'approved' if active else 'pending'),
            )
            cursor.execute(
                """
                INSERT INTO devices (id, organisation_id, user_id, device_name,
                                     device_type, public_key, status)
                VALUES (%s, %s, %s, %s, 'browser', %s, 'active')
                """,
                (device_id, org["id"], user_id, f"RBAC {label} device",
                 keys["public_key"]),
            )
    user = {"id": user_id, "email": email, "device_id": device_id,
            "keys": keys, "role": role}
    org["users"][label] = user
    return user


def login(client: TestClient, org: dict[str, Any], label: str) -> dict[str, str]:
    user = org["users"][label]
    response = client.post(
        "/auth/login",
        json={
            "organisation_id": str(org["id"]),
            "email": user["email"],
            "password": PASSWORD,
            "device_id": str(user["device_id"]),
        },
    )
    assert response.status_code == 200, response.text
    result = response.json()
    headers = {"Authorization": f"Bearer {result['session_token']}"}
    challenge = client.post(
        f"/sessions/{result['session_id']}/challenge", headers=headers
    )
    assert challenge.status_code == 200, challenge.text
    nonce = challenge.json()["nonce"]
    verify = client.post(
        f"/sessions/{result['session_id']}/verify",
        headers=headers,
        json={"nonce": nonce,
              "signature": sign_challenge(user["keys"]["private_key"], nonce)},
    )
    assert verify.status_code == 200, verify.text
    return headers


def delete_org(org: dict[str, Any]) -> None:
    with get_connection() as connection:
        with connection.cursor() as cursor:
            _assert_test_database(cursor)
            for table in (
                "challenges", "security_events", "sessions",
                "patient_records", "patient_assignments", "patients",
                "devices", "users",
            ):
                cursor.execute(
                    f"DELETE FROM {table} WHERE organisation_id = %s",
                    (org["id"],),
                )
            cursor.execute("DELETE FROM organisations WHERE id = %s", (org["id"],))


# ---------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------

@pytest.fixture(autouse=True)
def reset_rate_limits() -> None:
    with get_connection() as connection:
        with connection.cursor() as cursor:
            _assert_test_database(cursor)
            cursor.execute("DELETE FROM login_rate_limits")


@pytest.fixture(scope="module")
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def world() -> Generator[dict[str, Any], None, None]:
    """Hospital A (several roles + patients) and college B."""

    hospital = make_org("hospital", "Hospital A")
    college = make_org("college", "College B")

    for label, role in (
        ("admin", "admin"), ("doctor", "doctor"), ("nurse", "nurse"),
        ("employee", "employee"), ("officer", "security_officer"),
    ):
        add_user(hospital, label, role)
    add_user(college, "admin", "admin")
    add_user(college, "teacher", "teacher")
    add_user(college, "principal", "principal")

    # Patients: p1 assigned to doctor + nurse, p2 assigned to nobody.
    p1, p2 = uuid4(), uuid4()
    admin_id = hospital["users"]["admin"]["id"]
    with get_connection() as connection:
        with connection.cursor() as cursor:
            _assert_test_database(cursor)
            for pid, code in ((p1, "P-ASSIGNED"), (p2, "P-OTHER")):
                cursor.execute(
                    """
                    INSERT INTO patients (id, organisation_id, patient_code,
                        full_name, age, sex, department)
                    VALUES (%s, %s, %s, %s, 40, 'F', 'General')
                    """,
                    (pid, hospital["id"], code, f"Fictional {code}"),
                )
            for label in ("doctor", "nurse"):
                cursor.execute(
                    """
                    INSERT INTO patient_assignments
                        (organisation_id, patient_id, user_id)
                    VALUES (%s, %s, %s)
                    """,
                    (hospital["id"], p1, hospital["users"][label]["id"]),
                )
            for record_type in ("clinical_note", "nursing_observation"):
                cursor.execute(
                    """
                    INSERT INTO patient_records (organisation_id, patient_id,
                        record_type, content, created_by)
                    VALUES (%s, %s, %s, 'fictional demo text', %s)
                    """,
                    (hospital["id"], p1, record_type, admin_id),
                )

    yield {"hospital": hospital, "college": college}

    delete_org(hospital)
    delete_org(college)


# ---------------------------------------------------------------------
# 1. Identity and permission discovery
# ---------------------------------------------------------------------

def test_me_permissions_reflects_role_and_organisation(client, world):
    org = world["hospital"]
    admin = client.get("/me/permissions", headers=login(client, org, "admin"))
    assert admin.status_code == 200
    body = admin.json()
    assert body["organisation"]["organisation_type"] == "hospital"
    assert body["organisation"]["organisation_id"] == str(org["id"])
    assert "roles.manage" in body["permissions"]
    assert "dashboard.view" in body["permissions"]

    doctor = client.get("/me/permissions", headers=login(client, org, "doctor"))
    perms = doctor.json()["permissions"]
    assert "patients.view_assigned" in perms
    assert "dashboard.view" not in perms
    assert "roles.manage" not in perms


def test_college_roles_are_not_hospital_roles(client, world):
    college = world["college"]
    admin = client.get("/me/permissions", headers=login(client, college, "admin"))
    perms = admin.json()["permissions"]
    assert "roles.manage" in perms
    assert not any(p.startswith(("patients.", "records.")) for p in perms)

    principal = client.get(
        "/me/permissions", headers=login(client, college, "principal")
    ).json()["permissions"]
    assert "dashboard.view" in principal
    assert "roles.manage" not in principal


def test_user_with_unknown_role_has_no_permissions(client, world):
    org = world["hospital"]
    add_user(org, "ghost", "ghostrole")  # no roles row exists for this key
    headers = login(client, org, "ghost")
    assert client.get("/me/permissions", headers=headers).json()["permissions"] == []
    assert client.get(
        f"/dashboard/{org['id']}/summary", headers=headers
    ).status_code == 403


def test_unauthenticated_requests_are_rejected(client, world):
    org = world["hospital"]
    for path in (
        f"/dashboard/{org['id']}/summary",
        f"/organisations/{org['id']}/roles",
        "/me/permissions",
        "/rbac/permissions",
    ):
        assert client.get(path).status_code == 401, path


# ---------------------------------------------------------------------
# 2. Permission boundaries
# ---------------------------------------------------------------------

ADMIN_ONLY_GETS = (
    "/dashboard/{org}/summary",
    "/dashboard/{org}/events",
    "/organisations/{org}/devices",
    "/policies/{org}",
    "/monitoring/{org}/events",
    "/locations/{org}/hierarchy",
    "/locations/{org}/history",
    "/organisations/{org}/users/pending",
    "/organisations/{org}/roles",
)


@pytest.mark.parametrize("label", ["doctor", "nurse", "employee"])
def test_non_admin_roles_are_denied_admin_routes(client, world, label):
    org = world["hospital"]
    headers = login(client, org, label)
    for template in ADMIN_ONLY_GETS:
        response = client.get(template.format(org=org["id"]), headers=headers)
        assert response.status_code == 403, f"{label} {template}"


def test_college_teacher_is_denied_admin_routes(client, world):
    org = world["college"]
    headers = login(client, org, "teacher")
    for template in ADMIN_ONLY_GETS:
        assert client.get(
            template.format(org=org["id"]), headers=headers
        ).status_code == 403, template


def test_security_officer_is_read_only(client, world):
    org = world["hospital"]
    headers = login(client, org, "officer")
    assert client.get(
        f"/dashboard/{org['id']}/summary", headers=headers
    ).status_code == 200
    assert client.get(
        f"/organisations/{org['id']}/roles", headers=headers
    ).status_code == 200
    # Cannot manage roles or trigger the demo.
    assert client.post(
        f"/organisations/{org['id']}/roles", headers=headers,
        json={"key": "sneaky", "display_name": "Sneaky", "permissions": []},
    ).status_code == 403
    assert client.post(
        f"/demo/normal_access?session_id={uuid4()}", headers=headers
    ).status_code == 403


def test_admin_can_use_admin_routes(client, world):
    org = world["hospital"]
    headers = login(client, org, "admin")
    for template in ADMIN_ONLY_GETS:
        response = client.get(template.format(org=org["id"]), headers=headers)
        assert response.status_code == 200, f"{template}: {response.text}"


# ---------------------------------------------------------------------
# 3. Cross-organisation isolation
# ---------------------------------------------------------------------

def test_admin_cannot_read_another_organisations_data(client, world):
    a, b = world["hospital"], world["college"]
    headers = login(client, a, "admin")
    for template in ADMIN_ONLY_GETS:
        response = client.get(template.format(org=b["id"]), headers=headers)
        assert response.status_code == 403, template


def test_admin_cannot_write_to_another_organisation(client, world):
    a, b = world["hospital"], world["college"]
    headers = login(client, a, "admin")
    assert client.post(
        f"/organisations/{b['id']}/roles", headers=headers,
        json={"key": "intruder", "display_name": "Intruder", "permissions": []},
    ).status_code == 403
    assert client.put(
        f"/organisations/{b['id']}/branding", headers=headers,
        json={"primary_color": "#ff0000"},
    ).status_code == 403


def test_foreign_ids_inside_own_organisation_path_are_not_found(client, world):
    a, b = world["hospital"], world["college"]
    headers = login(client, a, "admin")

    # Role id belonging to org B used under org A's path.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM roles WHERE organisation_id = %s AND key = 'teacher'",
                (b["id"],),
            )
            foreign_role = cursor.fetchone()[0]
    response = client.put(
        f"/organisations/{a['id']}/roles/{foreign_role}/permissions",
        headers=headers, json={"permissions": ["org.view"]},
    )
    assert response.status_code == 404

    # User id belonging to org B used under org A's path.
    foreign_user = b["users"]["teacher"]["id"]
    response = client.put(
        f"/organisations/{a['id']}/users/{foreign_user}/role",
        headers=headers, json={"role": "employee"},
    )
    assert response.status_code == 404

    # The foreign role/user were not touched.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT role FROM users WHERE id = %s", (foreign_user,))
            assert cursor.fetchone()[0] == "teacher"


def test_role_keys_are_scoped_per_organisation(client, world):
    # The college has no 'doctor' role, so a hospital role cannot be
    # assigned to a college user.
    b = world["college"]
    headers = login(client, b, "admin")
    response = client.put(
        f"/organisations/{b['id']}/users/{b['users']['teacher']['id']}/role",
        headers=headers, json={"role": "doctor"},
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------
# 4. Hospital records enforced by permission
# ---------------------------------------------------------------------

def _codes(response) -> dict[str, list[str]]:
    return {
        p["patient_code"]: sorted(r["record_type"] for r in p["records"])
        for p in response.json()["records"]
    }


def test_hospital_records_by_role(client, world):
    org = world["hospital"]

    doctor = client.get("/protected/hospital-records",
                        headers=login(client, org, "doctor"))
    assert doctor.status_code == 200, doctor.text
    assert _codes(doctor) == {"P-ASSIGNED": ["clinical_note", "nursing_observation"]}

    nurse = client.get("/protected/hospital-records",
                       headers=login(client, org, "nurse"))
    assert _codes(nurse) == {"P-ASSIGNED": ["nursing_observation"]}

    admin = client.get("/protected/hospital-records",
                       headers=login(client, org, "admin"))
    assert set(_codes(admin)) == {"P-ASSIGNED", "P-OTHER"}

    employee = client.get("/protected/hospital-records",
                          headers=login(client, org, "employee"))
    assert employee.status_code == 403


def test_college_admin_cannot_read_hospital_records(client, world):
    response = client.get(
        "/protected/hospital-records",
        headers=login(client, world["college"], "admin"),
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------
# 5. Configurable roles: grant and immediate revocation
# ---------------------------------------------------------------------

def test_custom_role_grants_and_revokes_access_immediately(client, world):
    org = world["hospital"]
    admin = login(client, org, "admin")
    target = add_user(org, "auditee", "employee")
    target_headers = login(client, org, "auditee")
    dash = f"/dashboard/{org['id']}/summary"

    assert client.get(dash, headers=target_headers).status_code == 403

    created = client.post(
        f"/organisations/{org['id']}/roles", headers=admin,
        json={"key": "auditor", "display_name": "Auditor",
              "permissions": ["dashboard.view", "monitoring.view"]},
    )
    assert created.status_code == 201, created.text

    assigned = client.put(
        f"/organisations/{org['id']}/users/{target['id']}/role",
        headers=admin, json={"role": "auditor"},
    )
    assert assigned.status_code == 200, assigned.text

    # Same session, new permissions, no re-login needed.
    assert client.get(dash, headers=target_headers).status_code == 200
    assert client.get(f"/policies/{org['id']}", headers=target_headers).status_code == 403

    client.put(
        f"/organisations/{org['id']}/users/{target['id']}/role",
        headers=admin, json={"role": "employee"},
    )
    assert client.get(dash, headers=target_headers).status_code == 403


def test_extra_roles_add_permissions(client, world):
    org = world["hospital"]
    admin = login(client, org, "admin")
    target = add_user(org, "multirole", "employee")
    target_headers = login(client, org, "multirole")

    response = client.put(
        f"/organisations/{org['id']}/users/{target['id']}/role",
        headers=admin,
        json={"role": "employee", "extra_roles": ["security_officer"]},
    )
    assert response.status_code == 200, response.text
    assert client.get(
        f"/dashboard/{org['id']}/summary", headers=target_headers
    ).status_code == 200
    perms = client.get("/me/permissions", headers=target_headers).json()["permissions"]
    assert "dashboard.view" in perms and "roles.manage" not in perms


def test_role_changes_are_audited(client, world):
    org = world["hospital"]
    admin = login(client, org, "admin")
    client.post(
        f"/organisations/{org['id']}/roles", headers=admin,
        json={"key": "auditlog", "display_name": "Audit log check",
              "permissions": ["org.view"]},
    )
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT COUNT(*) FROM security_events
                WHERE organisation_id = %s AND event_type = 'rbac_role_created'
                """,
                (org["id"],),
            )
            assert cursor.fetchone()[0] >= 1


# ---------------------------------------------------------------------
# 6. Privilege-escalation guards
# ---------------------------------------------------------------------

def test_cannot_change_own_role(client, world):
    org = world["hospital"]
    admin = world["hospital"]["users"]["admin"]
    response = client.put(
        f"/organisations/{org['id']}/users/{admin['id']}/role",
        headers=login(client, org, "admin"), json={"role": "employee"},
    )
    assert response.status_code == 403


def test_cannot_grant_or_remove_permissions_you_do_not_hold(client, world):
    org = world["hospital"]
    admin = login(client, org, "admin")

    client.post(
        f"/organisations/{org['id']}/roles", headers=admin,
        json={"key": "rolemanager", "display_name": "Role manager",
              "permissions": ["roles.manage", "roles.view", "org.view"]},
    )
    manager = add_user(org, "rolemgr", "rolemanager")
    victim = add_user(org, "victim", "employee")
    manager_headers = login(client, org, "rolemgr")

    # Cannot create a role carrying a permission they lack.
    assert client.post(
        f"/organisations/{org['id']}/roles", headers=manager_headers,
        json={"key": "grabber", "display_name": "Grabber",
              "permissions": ["devices.manage"]},
    ).status_code == 403

    # Cannot hand out the admin role.
    assert client.put(
        f"/organisations/{org['id']}/users/{victim['id']}/role",
        headers=manager_headers, json={"role": "admin"},
    ).status_code == 403

    # Cannot strip permissions from the admin role.
    roles = client.get(
        f"/organisations/{org['id']}/roles", headers=manager_headers
    ).json()
    admin_role = next(r for r in roles if r["key"] == "admin")
    reduced = [p for p in admin_role["permissions"] if p != "devices.manage"]
    assert client.put(
        f"/organisations/{org['id']}/roles/{admin_role['role_id']}/permissions",
        headers=manager_headers, json={"permissions": reduced},
    ).status_code == 403
    assert manager["id"]


def test_admin_role_must_keep_roles_manage(client, world):
    org = world["hospital"]
    headers = login(client, org, "admin")
    roles = client.get(f"/organisations/{org['id']}/roles", headers=headers).json()
    admin_role = next(r for r in roles if r["key"] == "admin")
    reduced = [p for p in admin_role["permissions"] if p != "roles.manage"]
    response = client.put(
        f"/organisations/{org['id']}/roles/{admin_role['role_id']}/permissions",
        headers=headers, json={"permissions": reduced},
    )
    assert response.status_code == 409


def test_organisation_cannot_be_left_without_a_role_manager(client):
    org = make_org("hospital", "Lockout")
    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                _assert_test_database(cursor)
                cursor.execute(
                    """
                    INSERT INTO roles (organisation_id, key, display_name)
                    VALUES (%s, 'owner', 'Owner') RETURNING id
                    """,
                    (org["id"],),
                )
                owner_role = cursor.fetchone()[0]
                cursor.execute(
                    """
                    INSERT INTO role_permissions
                        (organisation_id, role_id, permission_key)
                    SELECT %s, %s, key FROM permissions
                    """,
                    (org["id"], owner_role),
                )
        add_user(org, "owner", "owner")
        headers = login(client, org, "owner")

        response = client.put(
            f"/organisations/{org['id']}/roles/{owner_role}/permissions",
            headers=headers,
            json={"permissions": ["org.view", "roles.view"]},
        )
        assert response.status_code == 409, response.text

        # The failed change was rolled back.
        perms = client.get("/me/permissions", headers=headers).json()["permissions"]
        assert "roles.manage" in perms
    finally:
        delete_org(org)


def test_self_registerable_roles_cannot_be_privileged(client, world):
    org = world["hospital"]
    headers = login(client, org, "admin")

    assert client.post(
        f"/organisations/{org['id']}/roles", headers=headers,
        json={"key": "openadmin", "display_name": "Open admin",
              "permissions": ["devices.manage"], "self_registerable": True},
    ).status_code == 400

    roles = client.get(f"/organisations/{org['id']}/roles", headers=headers).json()
    doctor = next(r for r in roles if r["key"] == "doctor")
    assert client.put(
        f"/organisations/{org['id']}/roles/{doctor['role_id']}/permissions",
        headers=headers,
        json={"permissions": doctor["permissions"] + ["devices.manage"]},
    ).status_code == 400


def test_role_input_validation(client, world):
    org = world["hospital"]
    headers = login(client, org, "admin")
    base = f"/organisations/{org['id']}/roles"

    assert client.post(base, headers=headers, json={
        "key": "x_unknown", "display_name": "Unknown perm",
        "permissions": ["not.a.permission"]}).status_code == 400
    assert client.post(base, headers=headers, json={
        "key": "Bad Key!", "display_name": "Bad key",
        "permissions": []}).status_code == 422
    assert client.post(base, headers=headers, json={
        "key": "admin", "display_name": "Duplicate",
        "permissions": []}).status_code == 409


# ---------------------------------------------------------------------
# 7. Registration and approval use organisation role configuration
# ---------------------------------------------------------------------

def test_registration_roles_come_from_organisation_configuration(client, world):
    hospital = client.get(
        f"/public/organisations/{world['hospital']['id']}/registration-roles"
    ).json()
    assert {r["key"] for r in hospital} == {"doctor", "nurse"}

    college = client.get(
        f"/public/organisations/{world['college']['id']}/registration-roles"
    ).json()
    assert {r["key"] for r in college} == {"teacher", "student", "staff"}

    unknown = client.get(
        f"/public/organisations/{uuid4()}/registration-roles"
    ).json()
    assert unknown == []


def test_registration_rejects_privileged_or_foreign_roles(client, world):
    org = world["hospital"]

    def register(role: str, organisation_id: UUID | str = org["id"]):
        return client.post("/auth/register", json={
            "organisation_id": str(organisation_id),
            "full_name": "Pending Person",
            "email": f"pending-{uuid4().hex[:8]}@rbac.test",
            "password": PASSWORD, "role": role,
        })

    assert register("admin").status_code == 400
    assert register("teacher").status_code == 400            # college-only role
    assert register("security_officer").status_code == 400   # not self-registerable
    assert register("doctor", uuid4()).status_code == 400    # unknown organisation
    assert register("Bad Role").status_code == 422
    assert register("doctor").status_code == 201


def test_approval_only_activates_self_registerable_pending_roles(client, world):
    org = world["hospital"]
    admin = login(client, org, "admin")

    pending_doctor = add_user(org, "pendingdoc", "doctor", active=False)
    inactive_admin = add_user(org, "inactiveadmin", "admin", active=False)

    ok = client.post(
        f"/organisations/{org['id']}/users/{pending_doctor['id']}/approve",
        headers=admin,
    )
    assert ok.status_code == 200, ok.text

    # A deactivated administrator cannot be re-enabled through this route.
    blocked = client.post(
        f"/organisations/{org['id']}/users/{inactive_admin['id']}/approve",
        headers=admin,
    )
    assert blocked.status_code == 404


def test_approval_requires_permission(client, world):
    org = world["hospital"]
    pending = add_user(org, "pendingnurse", "nurse", active=False)
    response = client.post(
        f"/organisations/{org['id']}/users/{pending['id']}/approve",
        headers=login(client, org, "doctor"),
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------
# 8. Organisation profile and branding
# ---------------------------------------------------------------------

def test_branding_update_and_validation(client, world):
    org = world["hospital"]
    headers = login(client, org, "admin")
    url = f"/organisations/{org['id']}/branding"

    ok = client.put(url, headers=headers, json={
        "primary_color": "#112233", "tagline": "Care first",
        "logo_url": "https://example.org/logo.png", "default_theme": "light"})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["branding"]["primary_color"] == "#112233"
    assert body["default_theme"] == "light"

    # Partial update keeps previously stored keys.
    again = client.put(url, headers=headers, json={"tagline": "Safety first"})
    assert again.json()["branding"]["primary_color"] == "#112233"
    assert again.json()["branding"]["tagline"] == "Safety first"

    for bad in (
        {"primary_color": "red"},
        {"primary_color": "#12345"},
        {"logo_url": "http://example.org/logo.png"},
        {"logo_url": "javascript:alert(1)"},
        {"logo_url": 'https://example.org/"onerror="x'},
        {"default_theme": "purple"},
    ):
        assert client.put(url, headers=headers, json=bad).status_code == 422, bad

    # Reset so other tests see a normal organisation.
    client.put(url, headers=headers, json={"default_theme": "dark"})


def test_branding_requires_permission(client, world):
    org = world["hospital"]
    response = client.put(
        f"/organisations/{org['id']}/branding",
        headers=login(client, org, "doctor"),
        json={"primary_color": "#ffffff"},
    )
    assert response.status_code == 403

    profile = client.get(
        f"/organisations/{org['id']}/profile",
        headers=login(client, org, "doctor"),
    )
    assert profile.status_code == 200
    assert profile.json()["organisation_type"] == "hospital"
