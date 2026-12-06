
from uuid import UUID
from typing import Any


def get_organisation_devices(
    connection: Any,
    organisation_id: UUID,
) -> list[dict]:
    """List devices registered in an organisation."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                id,
                user_id,
                device_name,
                device_type,
                status,
                registered_at,
                last_seen
            FROM devices
            WHERE organisation_id = %s
            ORDER BY registered_at DESC
            """,
            (organisation_id,),
        )

        rows = cursor.fetchall()

    return [
        {
            "device_id": str(row[0]),
            "user_id": str(row[1]),
            "device_name": row[2],
            "device_type": row[3],
            "status": row[4],
            "registered_at": row[5].isoformat() if row[5] else None,
            "last_seen": row[6].isoformat() if row[6] else None,
        }
        for row in rows
    ]


def approve_device(
    connection: Any,
    organisation_id: UUID,
    device_id: UUID,
) -> bool:
    """Approve a pending device."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE devices
            SET status = 'active'
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'pending'
            RETURNING id
            """,
            (organisation_id, device_id),
        )

        return cursor.fetchone() is not None


def revoke_device(
    connection: Any,
    organisation_id: UUID,
    device_id: UUID,
) -> int | None:
    """
    Revoke a device and all its active sessions.

    Returns:
        Number of sessions revoked, including zero.
        None if the device does not exist or is already revoked.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE devices
            SET status = 'revoked'
            WHERE organisation_id = %s
              AND id = %s
              AND status != 'revoked'
            RETURNING id
            """,
            (organisation_id, device_id),
        )

        device = cursor.fetchone()

        if device is None:
            return None

        cursor.execute(
            """
            UPDATE sessions
            SET status = 'revoked',
                revoked_at = CURRENT_TIMESTAMP
            WHERE organisation_id = %s
              AND device_id = %s
              AND status = 'active'
            RETURNING id
            """,
            (organisation_id, device_id),
        )

        return len(cursor.fetchall())
