from typing import Any
from uuid import UUID


def get_security_alerts(
    connection: Any,
    organisation_id: UUID,
    since_minutes: int = 60,
) -> dict:
    """
    Detect repeated denials and concentrated high-impact
    security decisions for one organisation.
    """

    if not 1 <= since_minutes <= 1440:
        raise ValueError(
            "since_minutes must be between 1 and 1440"
        )

    alerts = []

    with connection.cursor() as cursor:

        # Find sessions with repeated denied access.
        cursor.execute(
            """
            SELECT
                user_id,
                session_id,
                COUNT(*),
                MAX(created_at)
            FROM security_events
            WHERE organisation_id = %s
              AND decision = 'deny'
              AND created_at >= CURRENT_TIMESTAMP
                  - (INTERVAL '1 minute' * %s)
              AND session_id IS NOT NULL
            GROUP BY user_id, session_id
            HAVING COUNT(*) >= 3
            ORDER BY COUNT(*) DESC
            """,
            (organisation_id, since_minutes),
        )

        repeated_denials = cursor.fetchall()

        for row in repeated_denials:
            alerts.append({
                "alert_type": "repeated_access_denials",
                "severity": "high",
                "description": (
                    "Multiple denied access attempts "
                    "were recorded for one session."
                ),
                "user_id": str(row[0]) if row[0] else None,
                "session_id": str(row[1]),
                "occurrences": row[2],
                "last_occurrence": (
                    row[3].isoformat() if row[3] else None
                ),
            })

        # Detect a concentration of high-impact decisions.
        cursor.execute(
            """
            SELECT
                COUNT(*),
                COUNT(DISTINCT session_id)
            FROM security_events
            WHERE organisation_id = %s
              AND decision IN ('restrict', 'deny', 'revoke')
              AND created_at >= CURRENT_TIMESTAMP
                  - (INTERVAL '1 minute' * %s)
            """,
            (organisation_id, since_minutes),
        )

        high_impact = cursor.fetchone()

    if high_impact[0] >= 3:
        alerts.append({
            "alert_type": "high_impact_activity",
            "severity": "high",
            "description": (
                "Several restricted, denied or revoked "
                "access decisions occurred during the "
                "selected monitoring period."
            ),
            "occurrences": high_impact[0],
            "affected_sessions": high_impact[1],
        })

    return {
        "period_minutes": since_minutes,
        "alert_count": len(alerts),
        "alerts": alerts,
    }