"""Prediction interface used by the AdaptiveTrust gateway."""

from pathlib import Path
from typing import Any

from ml.anomaly_detector import calculate_anomaly_score
from ml.feature_builder import build_features
from ml.model_registry import DEFAULT_MODEL_PATH, load_model


def predict_anomaly(
    event: dict[str, Any],
    model: dict[str, Any] | None = None,
    model_path: str | Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    """Return an anomaly assessment from a supplied or registered model."""
    active_model = model if model is not None else load_model(model_path)
    features = build_features(event)
    result = calculate_anomaly_score(features, active_model)

    return {
        "available": True,
        **result,
    }
