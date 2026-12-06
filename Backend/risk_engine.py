
RISK_WEIGHTS = {
    "new_device": 15,
    "unusual_ip": 8,
    "unusual_location": 15,
    "unusual_time": 5,
    "failed_verification": 12,
    "high_request_count": 10,
    "sensitive_page_access": 10,
    "different_browser": 5,
    "multiple_locations": 20,
}


def calculate_risk(signals: dict[str, bool]) -> dict:
    """
    Calculate a risk score using security signals.

    The score is illustrative, not a probability.
    """

    score = 0
    triggered_signals = []

    for signal, weight in RISK_WEIGHTS.items():
        value = signals.get(signal, False)

        if not isinstance(value, bool):
            raise ValueError(
                f"Signal '{signal}' must be True or False."
            )

        if value:
            score += weight
            triggered_signals.append(signal)

    score = min(score, 100)

    if score < 25:
        decision = "allow"
    elif score < 50:
        decision = "monitor"
    elif score < 75:
        decision = "step_up"
    else:
        decision = "restrict"

    return {
        "risk_score": score,
        "decision": decision,
        "triggered_signals": triggered_signals,
    }
