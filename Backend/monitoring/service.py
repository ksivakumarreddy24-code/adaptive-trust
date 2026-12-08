from typing import Any
from uuid import UUID


ALLOWED_DECISIONS = {
    "allow",
    "monitor",
    "step_up",
    "restrict",
    "deny",
    "revoke",
}


def get_security_event_analytics(
    connection: Any,
    organisation_id: UUID,
    since_hours: int = 24,
) -> dict:
    """Return security event statistics for one organisation."""

    if not 1 <= since_hours <= 720:
        raise ValueError("since_hours must be between 1 and 720")

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE decision = 'allow'),
                COUNT(*) FILTER (WHERE decision = 'monitor'),
                COUNT(*) FILTER (WHERE decision = 'step_up'),
                COUNT(*) FILTER (WHERE decision = 'restrict'),
                COUNT(*) FILTER (WHERE decision = 'deny'),
                COUNT(*) FILTER (WHERE decision = 'revoke'),
                COALESCE(ROUND(AVG(risk_score), 2), 0),
                COALESCE(MAX(risk_score), 0)
            FROM security_events
            WHERE organisation_id = %s
              AND created_at >= CURRENT_TIMESTAMP
                  - (%s * INTERVAL '1 hour')
            """,
            (organisation_id, since_hours),
        )

        row = cursor.fetchone()

    return {
        "period_hours": since_hours,
        "total_events": row[0],
        "decisions": {
            "allow": row[1],
            "monitor": row[2],
            "step_up": row[3],
            "restrict": row[4],
            "deny": row[5],
            "revoke": row[6],
        },
        "average_risk_score": float(row[7]),
        "maximum_risk_score": row[8],
    }


def get_filtered_security_events(
    connection: Any,
    organisation_id: UUID,
    decision: str | None = None,
    event_type: str | None = None,
    since_hours: int = 24,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    """Return filtered, privacy-minimised security events."""

    if not 1 <= since_hours <= 720:
        raise ValueError("since_hours must be between 1 and 720")

    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    if offset < 0:
        raise ValueError("offset cannot be negative")

    if decision is not None and decision not in ALLOWED_DECISIONS:
        raise ValueError("Invalid decision filter")

    if event_type is not None and (
        not event_type.strip() or len(event_type) > 100
    ):
        raise ValueError("Invalid event_type filter")

    query = """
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
          AND created_at >= CURRENT_TIMESTAMP
              - (%s * INTERVAL '1 hour')
    """

    parameters: list[Any] = [
        organisation_id,
        since_hours,
    ]

    if decision is not None:
        query += " AND decision = %s"
        parameters.append(decision)

    if event_type is not None:
        query += " AND event_type = %s"
        parameters.append(event_type.strip())

    query += """
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s
    """

    parameters.extend([limit, offset])

    with connection.cursor() as cursor:
        cursor.execute(query, tuple(parameters))
        rows = cursor.fetchall()

    events = []

    for row in rows:
        details = row[4] if isinstance(row[4], dict) else {}

        triggered_signals = details.get(
            "triggered_signals",
            [],
        )

        if not isinstance(triggered_signals, list):
            triggered_signals = []

        events.append({
            "id": str(row[0]),
            "event_type": row[1],
            "risk_score": row[2],
            "decision": row[3],
            "triggered_signals": triggered_signals,
            "created_at": (
                row[5].isoformat() if row[5] else None
            ),
            "user_id": str(row[6]) if row[6] else None,
            "device_id": str(row[7]) if row[7] else None,
            "session_id": str(row[8]) if row[8] else None,
        })

    return events