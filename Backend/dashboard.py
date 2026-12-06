
from uuid import UUID
from typing import Any

from security_events import get_recent_security_events


def get_dashboard_summary(
    connection: Any,
    organisation_id: UUID,
) -> dict:
    """Get live dashboard statistics for one organisation."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                COUNT(*) FILTER (
                    WHERE status = 'active'
                      AND expires_at > CURRENT_TIMESTAMP
                ),
                COUNT(*) FILTER (
                    WHERE status = 'expired'
                       OR (
                           status = 'active'
                           AND expires_at <= CURRENT_TIMESTAMP
                       )
                ),
                COUNT(*) FILTER (
                    WHERE status = 'revoked'
                )
            FROM sessions
            WHERE organisation_id = %s
            """,
            (organisation_id,),
        )

        session_counts = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE status = 'active'),
                COUNT(*) FILTER (WHERE status = 'pending'),
                COUNT(*) FILTER (WHERE status = 'revoked')
            FROM devices
            WHERE organisation_id = %s
            """,
            (organisation_id,),
        )

        device_counts = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE decision = 'allow'),
                COUNT(*) FILTER (WHERE decision = 'monitor'),
                COUNT(*) FILTER (WHERE decision = 'step_up'),
                COUNT(*) FILTER (
                    WHERE decision IN ('restrict', 'deny', 'revoke')
                )
            FROM security_events
            WHERE organisation_id = %s
              AND created_at >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
            """,
            (organisation_id,),
        )

        event_counts = cursor.fetchone()

    return {
        "sessions": {
            "active": session_counts[0],
            "expired": session_counts[1],
            "revoked": session_counts[2],
        },
        "devices": {
            "total": device_counts[0],
            "active": device_counts[1],
            "pending": device_counts[2],
            "revoked": device_counts[3],
        },
        "security_events_last_24_hours": {
            "total": event_counts[0],
            "allowed": event_counts[1],
            "monitored": event_counts[2],
            "step_up": event_counts[3],
            "restricted_or_denied": event_counts[4],
        },
    }


def get_dashboard_events(
    connection: Any,
    organisation_id: UUID,
    limit: int = 20,
) -> list[dict]:
    """Get recent security events for the dashboard."""

    return get_recent_security_events(
        connection=connection,
        organisation_id=organisation_id,
        limit=limit,
    )
