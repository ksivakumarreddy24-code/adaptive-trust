
from uuid import UUID
from typing import Any


REQUEST_WINDOW_SECONDS = 60
HIGH_REQUEST_THRESHOLD = 30


def collect_risk_signals(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    client_ip: str | None,
    user_agent: str,
    sensitive_page_access: bool,
) -> dict[str, bool]:
    """
    Detect request-level risk signals for an existing session.

    The session row is locked while its request counter is updated.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                last_ip::TEXT,
                last_user_agent,
                request_window_started_at,
                request_count
            FROM sessions
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'active'
            FOR UPDATE
            """,
            (organisation_id, session_id),
        )

        previous = cursor.fetchone()

        if previous is None:
            raise ValueError("Active session not found")

        previous_ip = previous[0]
        previous_user_agent = previous[1]
        window_started_at = previous[2]
        request_count = previous[3] or 0

        cursor.execute("SELECT CURRENT_TIMESTAMP")
        current_time = cursor.fetchone()[0]

        if (
            window_started_at is None
            or (current_time - window_started_at).total_seconds()
            >= REQUEST_WINDOW_SECONDS
        ):
            window_started_at = current_time
            request_count = 1
        else:
            request_count += 1

        high_request_count = request_count > HIGH_REQUEST_THRESHOLD

        cursor.execute(
            """
            UPDATE sessions
            SET request_window_started_at = %s,
                request_count = %s
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'active'
            """,
            (
                window_started_at,
                request_count,
                organisation_id,
                session_id,
            ),
        )

    unusual_ip = bool(
        client_ip
        and previous_ip
        and client_ip != previous_ip
    )

    different_browser = bool(
        user_agent
        and previous_user_agent
        and user_agent != previous_user_agent
    )

    return {
        "new_device": False,
        "unusual_ip": unusual_ip,
        "unusual_location": False,
        "unusual_time": False,
        "failed_verification": False,
        "high_request_count": high_request_count,
        "sensitive_page_access": sensitive_page_access,
        "different_browser": different_browser,
        "multiple_locations": False,
    }
