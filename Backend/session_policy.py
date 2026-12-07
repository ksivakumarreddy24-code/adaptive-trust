
from datetime import datetime, timedelta
from typing import Any


IDLE_TIMEOUT_MINUTES = 30
ABSOLUTE_SESSION_HOURS = 8


def evaluate_session_policy(
    last_activity: datetime,
    expires_at: datetime,
    current_time: datetime,
) -> dict[str, Any]:
    """
    Evaluate idle and absolute session expiration.

    Absolute expiry is checked first.
    """

    if current_time >= expires_at:
        return {
            "valid": False,
            "reason": "Session expired",
        }

    idle_expiry = last_activity + timedelta(
        minutes=IDLE_TIMEOUT_MINUTES
    )

    if current_time >= idle_expiry:
        return {
            "valid": False,
            "reason": "Session idle timeout",
        }

    return {
        "valid": True,
        "reason": None,
    }
