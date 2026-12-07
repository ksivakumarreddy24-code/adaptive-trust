"""Basic labelled evaluation metrics for the anomaly detector."""

from typing import Any

from ml.feature_builder import build_features
from ml.anomaly_detector import calculate_anomaly_score


def evaluate_model(
    events: list[dict[str, Any]],
    labels: list[bool],
    model: dict[str, Any],
) -> dict[str, float | int]:
    """Evaluate predictions against labels (True means anomalous)."""
    if len(events) != len(labels):
        raise ValueError("events and labels must have equal lengths")
    if not events:
        raise ValueError("At least one evaluation event is required")

    true_positive = false_positive = true_negative = false_negative = 0

    for event, actual in zip(events, labels):
        features = build_features(event)
        predicted = calculate_anomaly_score(features, model)["is_anomaly"]

        if predicted and actual:
            true_positive += 1
        elif predicted and not actual:
            false_positive += 1
        elif not predicted and not actual:
            true_negative += 1
        else:
            false_negative += 1

    total = len(events)
    precision_denominator = true_positive + false_positive
    recall_denominator = true_positive + false_negative

    return {
        "accuracy": (true_positive + true_negative) / total,
        "precision": (
            true_positive / precision_denominator
            if precision_denominator else 0.0
        ),
        "recall": (
            true_positive / recall_denominator
            if recall_denominator else 0.0
        ),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "false_negative": false_negative,
    }
