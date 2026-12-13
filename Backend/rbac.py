"""Configurable, organisation-scoped role-based access control.

Design rules
------------
* The organisation that applies to a request ALWAYS comes from the
  authenticated session, never from a client-supplied value alone.
* Permissions are resolved from the database on every request, so a role
  change takes effect immediately (no stale permissions in a session).
* A user's effective permissions are the union of:
    - the role whose key equals users.role (the primary role), and
    - any extra roles in user_roles.
* Unknown role keys resolve to zero permissions (fail closed).
* Management operations cannot be used to escalate privilege:
    - a caller may only add/remove permissions they hold themselves,
    - nobody can change their own role,
    - the organisation can never be left without a roles.manage holder,
    - self-registerable roles can never carry privileged permissions.
"""

from __future__ import annotations

import re
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from security_events import record_security_event

ROLE_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,19}$")

# Record types a role with records.view_nursing_types may read.
NURSING_RECORD_TYPES = frozenset(
    {"nursing_observation", "care_instruction", "treatment"}
)


# ---------------------------------------------------------------------
# Permission resolution
# ---------------------------------------------------------------------

def get_user_permissions(
    connection: Any,
    organisation_id: UUID,
    user_id: UUID,
) -> frozenset[str]:
    """Return the permission keys held by an active user of an organisation."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT DISTINCT rp.permission_key
            FROM users u
            JOIN roles r
              ON r.organisation_id = u.organisation_id
            JOIN role_permissions rp
              ON rp.organisation_id = r.organisation_id
             AND rp.role_id = r.id
            WHERE u.organisation_id = %s
              AND u.id = %s
              AND u.is_active = TRUE
              AND (
                    r.key = u.role
                    OR r.id IN (
                        SELECT ur.role_id
                        FROM user_roles ur
                        WHERE ur.organisation_id = u.organisation_id
                          AND ur.user_id = u.id
                    )
              )
            """,
            (organisation_id, user_id),
        )
        return frozenset(row[0] for row in cursor.fetchall())


def get_permission_catalogue(connection: Any) -> list[dict[str, Any]]:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT key, category, description, is_privileged
            FROM permissions
            ORDER BY category, key
            """
        )
        return [
            {
                "key": row[0],
                "category": row[1],
                "description": row[2],
                "is_privileged": row[3],
            }
            for row in cursor.fetchall()
        ]


def _catalogue_keys(connection: Any) -> tuple[set[str], set[str]]:
    """Return (all permission keys, privileged permission keys)."""

    with connection.cursor() as cursor:
        cursor.execute("SELECT key, is_privileged FROM permissions")
        rows = cursor.fetchall()
    return {r[0] for r in rows}, {r[0] for r in rows if r[1]}


# ---------------------------------------------------------------------
# Organisation profile
# ---------------------------------------------------------------------

def get_organisation_profile(
    connection: Any,
    organisation_id: UUID,
) -> dict[str, Any]:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT id, name, organisation_type, branding, default_theme
            FROM organisations
            WHERE id = %s
            """,
            (organisation_id,),
        )
        row = cursor.fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Organisation not found")

    return {
        "organisation_id": str(row[0]),
        "name": row[1],
        "organisation_type": row[2],
        "branding": row[3] or {},
        "default_theme": row[4],
    }


def update_organisation_branding(
    connection: Any,
    organisation_id: UUID,
    actor_user_id: UUID,
    session_id: UUID,
    branding: dict[str, Any],
    default_theme: str | None,
) -> dict[str, Any]:
    import json

    with connection.cursor() as cursor:
        if default_theme is None:
            cursor.execute(
                "UPDATE organisations SET branding = %s::jsonb WHERE id = %s",
                (json.dumps(branding), organisation_id),
            )
        else:
            cursor.execute(
                """
                UPDATE organisations
                SET branding = %s::jsonb, default_theme = %s
                WHERE id = %s
                """,
                (json.dumps(branding), default_theme, organisation_id),
            )

    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        event_type="org_branding_updated",
        risk_score=0,
        decision="allow",
        user_id=actor_user_id,
        session_id=session_id,
        details={"keys": sorted(branding.keys()), "default_theme": default_theme},
    )
    return get_organisation_profile(connection, organisation_id)


# ---------------------------------------------------------------------
# Role listing
# ---------------------------------------------------------------------

def list_roles(connection: Any, organisation_id: UUID) -> list[dict[str, Any]]:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                r.id, r.key, r.display_name, r.description,
                r.is_system, r.self_registerable,
                COALESCE(
                    ARRAY(
                        SELECT rp.permission_key
                        FROM role_permissions rp
                        WHERE rp.organisation_id = r.organisation_id
                          AND rp.role_id = r.id
                        ORDER BY rp.permission_key
                    ),
                    ARRAY[]::VARCHAR[]
                ),
                (
                    SELECT COUNT(*) FROM users u
                    WHERE u.organisation_id = r.organisation_id
                      AND u.is_active = TRUE
                      AND (
                        u.role = r.key
                        OR EXISTS (
                            SELECT 1 FROM user_roles ur
                            WHERE ur.organisation_id = u.organisation_id
                              AND ur.user_id = u.id
                              AND ur.role_id = r.id
                        )
                      )
                )
            FROM roles r
            WHERE r.organisation_id = %s
            ORDER BY r.is_system DESC, r.key
            """,
            (organisation_id,),
        )
        rows = cursor.fetchall()

    return [
        {
            "role_id": str(row[0]),
            "key": row[1],
            "display_name": row[2],
            "description": row[3],
            "is_system": row[4],
            "self_registerable": row[5],
            "permissions": list(row[6]),
            "active_members": row[7],
        }
        for row in rows
    ]


# Return only roles that this organisation allows people to request during registration.
def get_registration_roles(
    connection: Any,
    organisation_id: UUID,
) -> list[dict[str, str]]:
    """Roles a person may request when self-registering (no privileges)."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT r.key, r.display_name
            FROM roles r
            JOIN organisations o ON o.id = r.organisation_id AND o.is_active = TRUE
            WHERE r.organisation_id = %s AND r.self_registerable = TRUE
            ORDER BY r.display_name
            """,
            (organisation_id,),
        )
        return [{"key": r[0], "display_name": r[1]} for r in cursor.fetchall()]


# Check the requested role in this organisation; an organisation code never grants admin rights.
def is_self_registerable_role(
    connection: Any,
    organisation_id: UUID,
    role_key: str,
) -> bool:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT 1 FROM roles r
            JOIN organisations o ON o.id = r.organisation_id AND o.is_active = TRUE
            WHERE r.organisation_id = %s AND r.key = %s AND r.self_registerable = TRUE
            """,
            (organisation_id, role_key),
        )
        return cursor.fetchone() is not None


# ---------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------

def _validate_permissions(
    connection: Any,
    permissions: list[str],
    self_registerable: bool,
) -> set[str]:
    wanted = set(permissions)
    known, privileged = _catalogue_keys(connection)

    unknown = wanted - known
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown permission(s): {', '.join(sorted(unknown))}",
        )

    if self_registerable and (wanted & privileged):
        raise HTTPException(
            status_code=400,
            detail="Self-registerable roles cannot hold privileged permissions",
        )

    return wanted


def _require_actor_holds(
    actor_permissions: frozenset[str],
    needed: set[str],
) -> None:
    missing = needed - actor_permissions
    if missing:
        raise HTTPException(
            status_code=403,
            detail="You cannot grant or remove permissions you do not hold",
        )


def _ensure_roles_manage_holder_exists(
    connection: Any,
    organisation_id: UUID,
) -> None:
    """Never leave an organisation without an active roles.manage holder."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM users u
            WHERE u.organisation_id = %s
              AND u.is_active = TRUE
              AND EXISTS (
                SELECT 1
                FROM roles r
                JOIN role_permissions rp
                  ON rp.organisation_id = r.organisation_id
                 AND rp.role_id = r.id
                WHERE r.organisation_id = u.organisation_id
                  AND rp.permission_key = 'roles.manage'
                  AND (
                    r.key = u.role
                    OR r.id IN (
                        SELECT ur.role_id FROM user_roles ur
                        WHERE ur.organisation_id = u.organisation_id
                          AND ur.user_id = u.id
                    )
                  )
              )
            """,
            (organisation_id,),
        )
        count = cursor.fetchone()[0]

    if count < 1:
        raise HTTPException(
            status_code=409,
            detail="This change would leave the organisation without "
                   "anyone able to manage roles",
        )


def _role_permissions(
    connection: Any,
    organisation_id: UUID,
    role_id: UUID,
) -> set[str]:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT permission_key FROM role_permissions
            WHERE organisation_id = %s AND role_id = %s
            """,
            (organisation_id, role_id),
        )
        return {r[0] for r in cursor.fetchall()}


# ---------------------------------------------------------------------
# Role management
# ---------------------------------------------------------------------

def create_role(
    connection: Any,
    organisation_id: UUID,
    actor: dict[str, Any],
    key: str,
    display_name: str,
    description: str,
    permissions: list[str],
    self_registerable: bool,
) -> dict[str, Any]:
    if not ROLE_KEY_PATTERN.match(key):
        raise HTTPException(
            status_code=422,
            detail="Role key must be 2-20 characters: lowercase letters, "
                   "digits and underscores, starting with a letter",
        )

    wanted = _validate_permissions(connection, permissions, self_registerable)
    _require_actor_holds(actor["permissions"], wanted)

    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT 1 FROM roles WHERE organisation_id = %s AND key = %s",
            (organisation_id, key),
        )
        if cursor.fetchone():
            raise HTTPException(status_code=409, detail="Role key already exists")

        cursor.execute(
            """
            INSERT INTO roles (
                organisation_id, key, display_name, description,
                is_system, self_registerable
            )
            VALUES (%s, %s, %s, %s, FALSE, %s)
            RETURNING id
            """,
            (organisation_id, key, display_name, description, self_registerable),
        )
        role_id = cursor.fetchone()[0]

        for permission in sorted(wanted):
            cursor.execute(
                """
                INSERT INTO role_permissions
                    (organisation_id, role_id, permission_key)
                VALUES (%s, %s, %s)
                """,
                (organisation_id, role_id, permission),
            )

    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        event_type="rbac_role_created",
        risk_score=0,
        decision="allow",
        user_id=actor["user_id"],
        session_id=actor["session_id"],
        details={"role_key": key, "permissions": sorted(wanted)},
    )

    return {"role_id": str(role_id), "key": key, "permissions": sorted(wanted)}


def set_role_permissions(
    connection: Any,
    organisation_id: UUID,
    role_id: UUID,
    actor: dict[str, Any],
    permissions: list[str],
    self_registerable: bool | None,
) -> dict[str, Any]:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT key, is_system, self_registerable
            FROM roles
            WHERE organisation_id = %s AND id = %s
            """,
            (organisation_id, role_id),
        )
        role = cursor.fetchone()

    # A role id from another organisation is simply "not found".
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found")

    role_key, is_system, current_self_reg = role
    new_self_reg = current_self_reg if self_registerable is None else self_registerable

    wanted = _validate_permissions(connection, permissions, new_self_reg)
    current = _role_permissions(connection, organisation_id, role_id)

    _require_actor_holds(actor["permissions"], wanted ^ current)

    if is_system and "roles.manage" not in wanted:
        raise HTTPException(
            status_code=409,
            detail="The administrator role must keep roles.manage",
        )

    with connection.cursor() as cursor:
        cursor.execute(
            """
            DELETE FROM role_permissions
            WHERE organisation_id = %s AND role_id = %s
            """,
            (organisation_id, role_id),
        )
        for permission in sorted(wanted):
            cursor.execute(
                """
                INSERT INTO role_permissions
                    (organisation_id, role_id, permission_key)
                VALUES (%s, %s, %s)
                """,
                (organisation_id, role_id, permission),
            )
        cursor.execute(
            """
            UPDATE roles SET self_registerable = %s
            WHERE organisation_id = %s AND id = %s
            """,
            (new_self_reg, organisation_id, role_id),
        )

    _ensure_roles_manage_holder_exists(connection, organisation_id)

    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        event_type="rbac_role_permissions_changed",
        risk_score=0,
        decision="allow",
        user_id=actor["user_id"],
        session_id=actor["session_id"],
        details={
            "role_key": role_key,
            "added": sorted(wanted - current),
            "removed": sorted(current - wanted),
        },
    )

    return {
        "role_id": str(role_id),
        "key": role_key,
        "permissions": sorted(wanted),
        "self_registerable": new_self_reg,
    }


def set_user_roles(
    connection: Any,
    organisation_id: UUID,
    target_user_id: UUID,
    actor: dict[str, Any],
    primary_role: str,
    extra_roles: list[str],
) -> dict[str, Any]:
    if target_user_id == actor["user_id"]:
        raise HTTPException(
            status_code=403,
            detail="You cannot change your own role",
        )

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT role FROM users
            WHERE organisation_id = %s AND id = %s
            """,
            (organisation_id, target_user_id),
        )
        target = cursor.fetchone()

    # A user id from another organisation is simply "not found".
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    old_primary = target[0]

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT r.key
            FROM user_roles ur
            JOIN roles r
              ON r.organisation_id = ur.organisation_id AND r.id = ur.role_id
            WHERE ur.organisation_id = %s AND ur.user_id = %s
            """,
            (organisation_id, target_user_id),
        )
        old_extras = {row[0] for row in cursor.fetchall()}

    new_extras = {key for key in extra_roles if key != primary_role}
    requested_keys = {primary_role} | new_extras

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT key, id FROM roles
            WHERE organisation_id = %s AND key = ANY(%s)
            """,
            (organisation_id, list(requested_keys)),
        )
        role_ids = {row[0]: row[1] for row in cursor.fetchall()}

    missing = requested_keys - set(role_ids)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown role(s) for this organisation: "
                   f"{', '.join(sorted(missing))}",
        )

    # Escalation guard: every role added or removed must be fully covered
    # by the caller's own permissions.
    old_keys = {old_primary} | old_extras
    changed_keys = old_keys ^ requested_keys
    if changed_keys:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT DISTINCT rp.permission_key
                FROM roles r
                JOIN role_permissions rp
                  ON rp.organisation_id = r.organisation_id
                 AND rp.role_id = r.id
                WHERE r.organisation_id = %s AND r.key = ANY(%s)
                """,
                (organisation_id, list(changed_keys)),
            )
            affected = {row[0] for row in cursor.fetchall()}
        _require_actor_holds(actor["permissions"], affected)

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE users SET role = %s
            WHERE organisation_id = %s AND id = %s
            """,
            (primary_role, organisation_id, target_user_id),
        )
        cursor.execute(
            """
            DELETE FROM user_roles
            WHERE organisation_id = %s AND user_id = %s
            """,
            (organisation_id, target_user_id),
        )
        for key in sorted(new_extras):
            cursor.execute(
                """
                INSERT INTO user_roles
                    (organisation_id, user_id, role_id, assigned_by)
                VALUES (%s, %s, %s, %s)
                """,
                (organisation_id, target_user_id, role_ids[key],
                 actor["user_id"]),
            )

    _ensure_roles_manage_holder_exists(connection, organisation_id)

    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        event_type="rbac_user_role_changed",
        risk_score=0,
        decision="allow",
        user_id=actor["user_id"],
        session_id=actor["session_id"],
        details={
            "target_user_id": str(target_user_id),
            "old_roles": sorted(old_keys),
            "new_roles": sorted(requested_keys),
        },
    )

    return {
        "user_id": str(target_user_id),
        "role": primary_role,
        "extra_roles": sorted(new_extras),
    }
