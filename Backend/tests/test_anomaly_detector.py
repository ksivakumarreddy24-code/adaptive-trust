
from pathlib import Path

from ml.model_trainer import train_model
from ml.predictor import predict_anomaly


def normal_event(hour: int) -> dict[str, object]:
    return {
        "request_hour": hour % 24,
        "requests_last_minute": 4,
        "failed_verifications": 0,
        "device_age_days": 30,
        "ip_change_count": 0,
        "location_change_km": 0,
        "sensitive_access_count": 1,
        "new_device": False,
    }


def test_detector_flags_extreme_behaviour(tmp_path: Path) -> None:
    baseline = [normal_event(index) for index in range(20)]

    model = train_model(
        baseline,
        model_path=str(tmp_path / "baseline-model.json"),
    )

    unusual = normal_event(3)
    unusual["requests_last_minute"] = 500
    unusual["failed_verifications"] = 20
    unusual["new_device"] = True

    result = predict_anomaly(unusual, model=model)

    assert result["available"] is True
    assert result["is_anomaly"] is True
    assert result["anomaly_score"] > 0
