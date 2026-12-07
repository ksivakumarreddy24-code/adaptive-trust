
from uuid import UUID
from typing import Any

def get_user_sessions(
    connection: Any,
    organisation_id: UUID,
    user_id: UUID,
) -> list[dict]:
    """Get all sessions belonging to a user in an organisation."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                id,
                device_id,
                status,
                created_at,
                last_activity,
                expires_at,
                revoked_at
            FROM sessions
            WHERE organisation_id = %s
              AND user_id = %s
            ORDER BY created_at DESC
            """,
            (organisation_id, user_id),
        )

        rows = cursor.fetchall()

    return [
        {
            "session_id": str(row[0]),
            "device_id": str(row[1]),
            "status": row[2],
            "created_at": row[3].isoformat() if row[3] else None,
            "last_activity": row[4].isoformat() if row[4] else None,
            "expires_at": row[5].isoformat() if row[5] else None,
            "revoked_at": row[6].isoformat() if row[6] else None,
        }
        for row in rows
    ]

def revoke_session(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    user_id: UUID | None = None,
) -> bool:
    """Revoke a session. Optionally restrict it to its owner."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE sessions
            SET status = 'revoked',
                revoked_at = CURRENT_TIMESTAMP
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'active'
              AND (%s IS NULL OR user_id = %s)
            RETURNING id
            """,
            (
                organisation_id,
                session_id,
                user_id,
                user_id,
            ),
        )

        return cursor.fetchone() is not None

def expire_old_sessions(connection: Any) -> int:
    """Mark expired active sessions as expired."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE sessions
            SET status = 'expired'
            WHERE status = 'active'
              AND expires_at <= CURRENT_TIMESTAMP
            RETURNING id
            """
        )

        expired_sessions = cursor.fetchall()

    return len(expired_sessions)