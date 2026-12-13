
import logging
from multiprocessing.dummy import connection
from typing import Any
from uuid import UUID
from policies import get_organisation_policy
from ml.model_registry import ModelArtifactError
from ml.predictor import predict_anomaly
from risk_engine import calculate_risk
from security_events import record_security_event
from session_policy import evaluate_session_policy

logger = logging.getLogger(__name__)


def build_gateway_ml_event(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    signals: dict[str, bool],
) -> dict[str, Any]:
    """Build a privacy-minimised ML event from current gateway observations."""
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT request_count, EXTRACT(HOUR FROM CURRENT_TIMESTAMP)
            FROM sessions
            WHERE organisation_id = %s
              AND id = %s
              AND status = 'active'
            """,
            (organisation_id, session_id),
        )
        observation = cursor.fetchone()

    if observation is None:
        raise ValueError("Active session not found for ML assessment")

    request_count, request_hour = observation

    return {
        "request_hour": int(request_hour),
        "requests_last_minute": max(0, int(request_count or 0)),
        "failed_verifications": 0,
        "device_age_days": 0,
        "ip_change_count": int(bool(signals.get("unusual_ip", False))),
        "location_change_km": max(0.0,float(signals.get("location_change_km", 0.0))),
        "sensitive_access_count": int(
            bool(signals.get("sensitive_page_access", False))
        ),
        "new_device": int(bool(signals.get("new_device", False))),
    }



def get_optional_ml_assessment(ml_event: dict[str, Any]) -> dict | None:
    """Return an ML assessment, or None when the model is unavailable."""
    try:
        result = predict_anomaly(ml_event)
        if result.get("available") is True:
            return result
    except (FileNotFoundError, ModelArtifactError) as error:
        logger.warning(
            "ML model unavailable or invalid; using rule-based scoring (%s)",
            type(error).__name__,
        )

    return None


# Re-check the organisation, user, device and session before allowing protected access.
def evaluate_access_request(
    connection: Any,
    organisation_id: UUID,
    session_id: UUID,
    signals: dict,
    event_type: str = "gateway_access",
) -> dict:
    """
    Evaluate a protected application access request.
    Validate the session, user, device and session policy before risk scoring.
    """
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT s.user_id,
                   s.device_id,
                   s.status,
                   s.expires_at,
                   s.last_activity,
                   d.status,
                   u.is_active
            FROM sessions s
            JOIN organisations o
              ON o.id = s.organisation_id AND o.is_active = TRUE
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
    organisation_policy = get_organisation_policy(
        connection=connection,
        organisation_id=organisation_id,
    )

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

    if (
        organisation_policy["require_device_approval"]
        and device_status != "active"
    ) or (
        not organisation_policy["require_device_approval"]
        and device_status not in {"active", "pending"}
    ):
        return {
            "allowed": False,
            "risk_score": 0,
            "decision": "deny",
            "reason": "Device is not permitted by organisation policy",
        }

    with connection.cursor() as cursor:
        cursor.execute("SELECT CURRENT_TIMESTAMP")
        current_time = cursor.fetchone()[0]

        session_policy_result = evaluate_session_policy(
            last_activity=last_activity,
            expires_at=expires_at,
            current_time=current_time,
            idle_timeout_minutes=organisation_policy["idle_timeout_minutes"],
        )


    if not session_policy_result["valid"]:
        reason = session_policy_result["reason"]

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

    # ML is optional. Session validation and policy checks above are not.
    ml_event = build_gateway_ml_event(
        connection=connection,
        organisation_id=organisation_id,
        session_id=session_id,
        signals=signals,
    )
    ml_assessment = get_optional_ml_assessment(ml_event)

    result = calculate_risk(
        signals,
        anomaly_assessment=ml_assessment,
        policy=organisation_policy,
    )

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
            "rule_risk_score": result["rule_risk_score"],
            "ml_risk_contribution": result["ml_risk_contribution"],
            "ml_assessment": result["ml_assessment"],
            "reason": "Hybrid adaptive risk evaluation",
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
