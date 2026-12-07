"""Train a robust baseline model from known-normal access observations."""

from datetime import datetime, timezone
from typing import Any

from ml.anomaly_detector import calculate_anomaly_score
from ml.feature_builder import build_features
from ml.model_registry import DEFAULT_MODEL_PATH, save_model
from ml.preprocessing import fit_robust_scaler

MIN_TRAINING_SAMPLES = 10


def train_model(
    events: list[dict[str, Any]],
    model_path: str | None = None,
) -> dict[str, Any]:
    """
    Train on reviewed, known-normal events and persist the model.

    Do not train on unreviewed live traffic: attackers could poison the
    baseline. At least ten baseline samples are required.
    """
    if len(events) < MIN_TRAINING_SAMPLES:
        raise ValueError(
            f"At least {MIN_TRAINING_SAMPLES} baseline events are required"
        )

    rows = [build_features(event) for event in events]
    scaler = fit_robust_scaler(rows)

    model: dict[str, Any] = {
        "model_version": 1,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sample_count": len(rows),
        "feature_names": list(rows[0].keys()),
        "medians": scaler["medians"],
        "scales": scaler["scales"],
        "distance_threshold": 2.5,
    }

    distances = [
        calculate_anomaly_score(row, model)["distance"]
        for row in rows
    ]
    ordered = sorted(distances)
    percentile_index = min(
        len(ordered) - 1,
        int(0.95 * (len(ordered) - 1)),
    )
    model["distance_threshold"] = max(
        2.5,
        float(ordered[percentile_index]) * 1.5,
    )

    save_model(model, model_path or DEFAULT_MODEL_PATH)
    return model
