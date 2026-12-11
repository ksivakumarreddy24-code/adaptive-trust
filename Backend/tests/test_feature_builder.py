import pytest

from ml.feature_builder import build_features


def test_build_features_returns_fixed_numeric_schema() -> None:
    features = build_features({
        "request_hour": 14,
        "requests_last_minute": 12,
        "new_device": True,
        "email": "must-not-be-retained@example.test",
    })

    assert features["request_hour"] == 14.0
    assert features["requests_last_minute"] == 12.0
    assert features["new_device"] == 1.0
    assert "email" not in features


def test_build_features_rejects_invalid_hour() -> None:
    with pytest.raises(ValueError):
        build_features({"request_hour": 25})


def test_build_features_rejects_negative_counts() -> None:
    with pytest.raises(ValueError):
        build_features({"failed_verifications": -1})
