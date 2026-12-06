

from uuid import UUID
from typing import Any

def record_security_event(
    connection: Any,
    organisation_id: UUID,
    event_type: str,
    risk_score: int,
    decision: str,
    user_id: UUID | None = None,
    device_id: UUID | None = None,
    session_id: UUID | None = None,
    details: dict | None = None,
) -> None:
    """
    Save a security event in PostgreSQL.
    The caller manages the database transaction.
    """

    if not 0 <= risk_score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    allowed_decisions = {
        "allow",
        "monitor",
        "step_up",
        "restrict",
        "deny",
        "revoke",
    }

    if decision not in allowed_decisions:
        raise ValueError("Invalid security decision")

    import json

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
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            """,
            (
                organisation_id,
                user_id,
                device_id,
                session_id,
                event_type,
                risk_score,
                decision,
                json.dumps(details or {}),
            ),
        )

def get_recent_security_events(
    connection: Any,
    organisation_id: UUID,
    limit: int = 20,
) -> list[dict]:
    """Return recent security events for one organisation."""

    limit = max(1, min(limit, 100))

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                id,
                event_type,
                risk_score,
                decision,
                details,
                created_at,
                user_id,
                device_id,
                session_id
            FROM security_events
            WHERE organisation_id = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (organisation_id, limit),
        )

        rows = cursor.fetchall()

    return [
        {
            "id": str(row[0]),
            "event_type": row[1],
            "risk_score": row[2],
            "decision": row[3],
            "details": row[4],
            "created_at": row[5].isoformat() if row[5] else None,
            "user_id": str(row[6]) if row[6] else None,
            "device_id": str(row[7]) if row[7] else None,
            "session_id": str(row[8]) if row[8] else None,
        }
        for row in rows
    ]