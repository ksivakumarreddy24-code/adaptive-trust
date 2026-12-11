
import math
from typing import Any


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

MAX_ML_RISK_CONTRIBUTION = 15



def _get_decision(score, policy=None):
    policy = policy or {}

    monitor_threshold = policy.get("monitor_threshold", 25)
    challenge_threshold = policy.get("challenge_threshold", 50)
    restrict_threshold = policy.get("restrict_threshold", 75)

    if score < monitor_threshold:
        return "allow"

    if score < challenge_threshold:
        return "monitor"

    if score < restrict_threshold:
        return "step_up"

    return "restrict"



def calculate_risk(signals: dict[str, bool],anomaly_assessment: dict[str, Any] | None = None, policy: dict | None = None ) -> dict[str, Any]:
    """
    Calculate risk using existing security rules and an optional
    validated ML anomaly assessment.

    Risk scores are indicators, not probabilities.
    """

    rule_score = 0
    triggered_signals = []

    for signal, weight in RISK_WEIGHTS.items():
        value = signals.get(signal, False)

        if not isinstance(value, bool):
            raise ValueError(
                f"Signal '{signal}' must be True or False."
            )

        if value:
            rule_score += weight
            triggered_signals.append(signal)

    rule_score = min(rule_score, 100)
    ml_contribution = 0
    ml_details = None

    if anomaly_assessment is not None:
        anomaly_score = anomaly_assessment.get("anomaly_score")
        is_anomaly = anomaly_assessment.get("is_anomaly")

        if (
            isinstance(anomaly_score, bool)
            or not isinstance(anomaly_score, (int, float))
            or not math.isfinite(anomaly_score)
            or not 0 <= anomaly_score <= 100
        ):
            raise ValueError("Invalid ML anomaly score")

        if not isinstance(is_anomaly, bool):
            raise ValueError("Invalid ML anomaly flag")

        # Only a detector-flagged anomaly adds to the risk score.
        if is_anomaly:
            ml_contribution = min(
                MAX_ML_RISK_CONTRIBUTION,
                math.ceil(
                    anomaly_score
                    * MAX_ML_RISK_CONTRIBUTION
                    / 100
                ),
            )
            triggered_signals.append("ml_anomaly")

        ml_details = {
            "anomaly_score": round(float(anomaly_score), 2),
            "is_anomaly": is_anomaly,
            "ml_risk_contribution": ml_contribution,
            "top_features": anomaly_assessment.get(
                "top_features", []
            ),
        }

    final_score = min(100, rule_score + ml_contribution)

    return {
        "risk_score": final_score,
        "rule_risk_score": rule_score,
        "ml_risk_contribution": ml_contribution,
        "ml_assessment": ml_details,
        "decision": _get_decision(final_score, policy),
        "triggered_signals": triggered_signals,
    }
