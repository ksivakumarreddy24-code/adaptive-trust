from pathlib import Path

from ml.model_trainer import train_model
from ml.model_registry import load_model
from ml.predictor import predict_anomaly


def test_model_can_be_saved_loaded_and_used(tmp_path: Path) -> None:
    baseline = [
        {
            "request_hour": index % 24,
            "requests_last_minute": 3,
            "failed_verifications": 0,
            "device_age_days": 20,
            "ip_change_count": 0,
            "location_change_km": 0,
            "sensitive_access_count": 1,
            "new_device": False,
        }
        for index in range(12)
    ]

    model_path = tmp_path / "model.json"
    train_model(baseline, model_path=str(model_path))
    loaded = load_model(model_path)

    result = predict_anomaly(baseline[0], model=loaded)

    assert loaded["sample_count"] == 12
    assert result["available"] is True
    assert result["is_anomaly"] is False
