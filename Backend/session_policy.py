from datetime import timedelta


def evaluate_session_policy(
    last_activity,
    expires_at,
    current_time,
    idle_timeout_minutes=30,
):
    if current_time >= expires_at:
        return {
            "valid": False,
            "reason": "Session expired",
        }

    idle_expiry = last_activity + timedelta(
        minutes=idle_timeout_minutes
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