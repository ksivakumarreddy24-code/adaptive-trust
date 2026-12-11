"""Explainable robust-distance anomaly detector."""

from math import sqrt
from typing import Any

from ml.dataset_schema import FEATURE_NAMES
from ml.preprocessing import transform_features


def calculate_anomaly_score(
    features: dict[str, float],
    model: dict[str, Any],
) -> dict[str, Any]:
    """
    Score behaviour against a trained baseline.

    This is a first statistical anomaly model, not a probability of attack.
    The score is a bounded indicator intended as one input to the rule engine.
    """
    scaler = {
        "medians": model["medians"],
        "scales": model["scales"],
    }
    z_scores = transform_features(features, scaler)
    distance = sqrt(
        sum(value * value for value in z_scores.values())
        / len(FEATURE_NAMES)
    )
    score = round(100.0 * (1.0 - (1.0 / (1.0 + distance))), 2)
    threshold = float(model.get("distance_threshold", 2.5))
    unusual = sorted(
        (
            {"feature": name, "deviation": round(abs(value), 2)}
            for name, value in z_scores.items()
        ),
        key=lambda item: item["deviation"],
        reverse=True,
    )

    return {
        "anomaly_score": score,
        "distance": round(distance, 4),
        "is_anomaly": distance >= threshold,
        "threshold": threshold,
        "top_features": unusual[:3],
    }
