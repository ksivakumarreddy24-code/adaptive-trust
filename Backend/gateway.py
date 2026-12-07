
from uuid import UUID
from typing import Any

from risk_engine import calculate_risk
from security_events import record_security_event
from session_policy import evaluate_session_policy


def evaluate_access_request(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    signals: dict,
    event_type: str = "gateway_access",
) -> dict:
    """
    Evaluate a protected application access request.

    Reject invalid sessions, inactive users, inactive devices,
    absolute expiry and idle expiry before risk scoring.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                s.user_id,
                s.device_id,
                s.status,
                s.expires_at,
                s.last_activity,
                d.status,
                u.is_active
            FROM sessions s
            JOIN devices d
              ON d.organisation_id = s.organisation_id
             AND d.id = s.device_id
            JOIN users u
              ON u.organisation_id = s.organisation_id
             AND u.id = s.user_id
            WHERE s.organisation_id = %s
              AND s.id = %s
            """,
            (organisation_id, session_id),
        )

        session = cursor.fetchone()

    if session is None:
        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": "Session not found",
        }

    (
        user_id,
        device_id,
        session_status,
        expires_at,
        last_activity,
        device_status,
        user_is_active,
    ) = session

    if session_status != "active":
        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": "Session is not active",
        }

    if not user_is_active:
        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": "User account is inactive",
        }

    if device_status != "active":
        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": "Device is not active",
        }

    with connection.cursor() as cursor:
        cursor.execute("SELECT CURRENT_TIMESTAMP")
        current_time = cursor.fetchone()[0]

    policy = evaluate_session_policy(
        last_activity=last_activity,
        expires_at=expires_at,
        current_time=current_time,
    )

    if not policy["valid"]:
        reason = policy["reason"]

        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE sessions
                SET status = 'expired'
                WHERE organisation_id = %s
                  AND id = %s
                  AND status = 'active'
                """,
                (organisation_id, session_id),
            )

        record_security_event(
            connection=connection,
            organisation_id=organisation_id,
            user_id=user_id,
            device_id=device_id,
            session_id=session_id,
            event_type="expired_session_access",
            risk_score=0,
            decision="deny",
            details={"reason": reason},
        )

        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": reason,
        }

    result = calculate_risk(signals)

    decision = result["decision"]
    allowed = decision in {"allow", "monitor"}

    record_security_event(
        connection=connection,
        organisation_id=organisation_id,
        user_id=user_id,
        device_id=device_id,
        session_id=session_id,
        event_type=event_type,
        risk_score=result["risk_score"],
        decision=decision,
        details={
            "triggered_signals": result["triggered_signals"],
            "reason": "Adaptive risk evaluation",
        },
    )

    if allowed:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE sessions
                SET last_activity = CURRENT_TIMESTAMP
                WHERE organisation_id = %s
                  AND id = %s
                  AND status = 'active'
                """,
                (organisation_id, session_id),
            )

    return {
        "allowed": allowed,
        "risk_score": result["risk_score"],
        "decision": decision,
        "triggered_signals": result["triggered_signals"],
        "user_id": str(user_id),
        "device_id": str(device_id),
        "session_id": str(session_id),
    }
