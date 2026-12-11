
import json
from typing import Any
from uuid import UUID


DEFAULT_POLICIES = {
    "require_mfa": False,
    "require_device_approval": True,
    "idle_timeout_minutes": 30,
    "absolute_session_hours": 8,
    "monitor_threshold": 25,
    "challenge_threshold": 50,
    "restrict_threshold": 75,
}


POLICY_COLUMNS = tuple(DEFAULT_POLICIES.keys())


def get_organisation_policy(
    connection: Any,
    organisation_id: UUID,
) -> dict[str, Any]:
    """Return an organisation's policy or the default policy."""

    columns = ", ".join(POLICY_COLUMNS)

    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            SELECT {columns}
            FROM organisation_security_policies
            WHERE organisation_id = %s
            """,
            (organisation_id,),
        )
        row = cursor.fetchone()

    if row is None:
        return DEFAULT_POLICIES.copy()

    return dict(zip(POLICY_COLUMNS, row))


def validate_policy(data: dict[str, Any]) -> dict[str, Any]:
    """Validate policy values before saving them."""

    unknown = set(data) - set(DEFAULT_POLICIES)

    if unknown:
        raise ValueError(
            f"Unsupported policy fields: {', '.join(sorted(unknown))}"
        )

    result = DEFAULT_POLICIES.copy()
    result.update(data)

    for field in ("require_mfa", "require_device_approval"):
        if not isinstance(result[field], bool):
            raise ValueError(f"{field} must be True or False")

    for field in (
        "idle_timeout_minutes",
        "absolute_session_hours",
        "monitor_threshold",
        "challenge_threshold",
        "restrict_threshold",
    ):
        value = result[field]

        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{field} must be an integer")

    if not 5 <= result["idle_timeout_minutes"] <= 1440:
        raise ValueError("Idle timeout must be between 5 and 1440 minutes")

    if not 1 <= result["absolute_session_hours"] <= 168:
        raise ValueError("Session lifetime must be between 1 and 168 hours")

    monitor = result["monitor_threshold"]
    challenge = result["challenge_threshold"]
    restrict = result["restrict_threshold"]

    if not (
        1 <= monitor < challenge < restrict <= 100
    ):
        raise ValueError(
            "Risk thresholds must increase in order and be between 1 and 100"
        )

    return result


def update_organisation_policy(
    connection: Any,
    organisation_id: UUID,
    changed_by: UUID,
    policy_data: dict[str, Any],
) -> dict[str, Any]:
    """Save organisation policies and record the change."""

    new_policy = validate_policy(policy_data)
    old_policy = get_organisation_policy(
        connection,
        organisation_id,
    )

    # Prevent administrators from locking out users who have not enrolled.
    if new_policy["require_mfa"]:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT COUNT(*)
                FROM users u
                WHERE u.organisation_id = %s
                  AND u.is_active = TRUE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM user_mfa m
                      WHERE m.organisation_id = u.organisation_id
                        AND m.user_id = u.id
                        AND m.enabled = TRUE
                  )
                """,
                (organisation_id,),
            )
            users_without_mfa = cursor.fetchone()[0]

        if users_without_mfa:
            raise ValueError(
                "MFA cannot be required until every active user has enrolled."
            )

    columns = ", ".join(POLICY_COLUMNS)
    placeholders = ", ".join(["%s"] * len(POLICY_COLUMNS))
    updates = ", ".join(
        f"{column} = EXCLUDED.{column}"
        for column in POLICY_COLUMNS
    )

    values = tuple(new_policy[column] for column in POLICY_COLUMNS)

    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            INSERT INTO organisation_security_policies (
                organisation_id,
                {columns},
                updated_by,
                updated_at
            )
            VALUES (%s, {placeholders}, %s, CURRENT_TIMESTAMP)
            ON CONFLICT (organisation_id)
            DO UPDATE SET
                {updates},
                updated_by = EXCLUDED.updated_by,
                updated_at = CURRENT_TIMESTAMP
            """,
            (organisation_id, *values, changed_by),
        )

        cursor.execute(
            """
            INSERT INTO organisation_policy_audit (
                organisation_id,
                changed_by,
                previous_values,
                new_values
            )
            VALUES (%s, %s, %s::jsonb, %s::jsonb)
            """,
            (
                organisation_id,
                changed_by,
                json.dumps(old_policy),
                json.dumps(new_policy),
            ),
        )

    return new_policy
