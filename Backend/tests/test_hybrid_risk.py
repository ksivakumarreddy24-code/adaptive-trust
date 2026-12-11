
import pytest

from risk_engine import calculate_risk


def normal_signals() -> dict[str, bool]:
    return {
        "new_device": False,
        "unusual_ip": False,
        "unusual_location": False,
        "unusual_time": False,
        "failed_verification": False,
        "high_request_count": False,
        "sensitive_page_access": True,
        "different_browser": False,
        "multiple_locations": False,
    }


def test_rule_engine_works_without_ml() -> None:
    result = calculate_risk(normal_signals())

    assert result["risk_score"] == 10
    assert result["rule_risk_score"] == 10
    assert result["ml_risk_contribution"] == 0
    assert result["decision"] == "allow"
    assert result["ml_assessment"] is None


def test_ml_anomaly_adds_capped_risk_contribution() -> None:
    result = calculate_risk(
        normal_signals(),
        anomaly_assessment={
            "anomaly_score": 90,
            "is_anomaly": True,
            "top_features": [
                {"feature": "requests_last_minute", "deviation": 5.2}
            ],
        },
    )

    assert result["rule_risk_score"] == 10
    assert result["ml_risk_contribution"] == 14
    assert result["risk_score"] == 24
    assert result["decision"] == "allow"
    assert "ml_anomaly" in result["triggered_signals"]


def test_ml_contribution_is_capped_at_15() -> None:
    result = calculate_risk(
        {
            **normal_signals(),
            "new_device": True,
            "unusual_ip": True,
            "unusual_location": True,
            "failed_verification": True,
            "high_request_count": True,
            "different_browser": True,
            "multiple_locations": True,
        },
        anomaly_assessment={
            "anomaly_score": 100,
            "is_anomaly": True,
        },
    )

    assert result["ml_risk_contribution"] == 15
    assert result["risk_score"] == 100
    assert result["decision"] == "restrict"


def test_non_anomaly_does_not_add_ml_risk() -> None:
    result = calculate_risk(
        normal_signals(),
        anomaly_assessment={
            "anomaly_score": 80,
            "is_anomaly": False,
        },
    )

    assert result["ml_risk_contribution"] == 0
    assert result["risk_score"] == 10
    assert "ml_anomaly" not in result["triggered_signals"]


@pytest.mark.parametrize("score", [-1, 101, float("nan"), float("inf"), True])
def test_invalid_ml_score_is_rejected(score: object) -> None:
    with pytest.raises(ValueError):
        calculate_risk(
            normal_signals(),
            anomaly_assessment={
                "anomaly_score": score,
                "is_anomaly": True,
            },
        )


def test_invalid_ml_anomaly_flag_is_rejected() -> None:
    with pytest.raises(ValueError):
        calculate_risk(
            normal_signals(),
            anomaly_assessment={
                "anomaly_score": 80,
                "is_anomaly": "yes",
            },
        )


def test_existing_rule_signal_validation_remains() -> None:
    signals = normal_signals()
    signals["sensitive_page_access"] = False
    signals["new_device"] = True
    signals["unusual_ip"] = True

    result = calculate_risk(signals)

    assert result["risk_score"] == 23
    assert result["rule_risk_score"] == 23
    assert result["ml_risk_contribution"] == 0
    assert result["decision"] == "allow"
