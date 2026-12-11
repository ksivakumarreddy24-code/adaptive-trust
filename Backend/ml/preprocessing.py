"""Robust scaling utilities for anomaly detection."""

from collections.abc import Sequence
from statistics import median

from ml.dataset_schema import FEATURE_NAMES, validate_features


def fit_robust_scaler(
    rows: Sequence[dict[str, float]],
) -> dict[str, dict[str, float]]:
    """Fit median/MAD scaling using trusted baseline observations."""
    if not rows:
        raise ValueError("At least one training row is required")

    validated = [validate_features(row) for row in rows]
    medians: dict[str, float] = {}
    scales: dict[str, float] = {}

    for name in FEATURE_NAMES:
        values = [row[name] for row in validated]
        centre = float(median(values))
        deviations = [abs(value - centre) for value in values]
        mad = float(median(deviations))
        medians[name] = centre
        # 1.4826 makes MAD comparable to standard deviation for normal data.
        scales[name] = max(mad * 1.4826, 1.0)

    return {"medians": medians, "scales": scales}


def transform_features(
    features: dict[str, float],
    scaler: dict[str, dict[str, float]],
) -> dict[str, float]:
    """Convert raw features to bounded robust z-scores."""
    values = validate_features(features)
    transformed: dict[str, float] = {}

    for name in FEATURE_NAMES:
        centre = scaler["medians"][name]
        scale = scaler["scales"][name]
        if scale <= 0:
            raise ValueError(f"Invalid scale for feature {name}")
        z_score = (values[name] - centre) / scale
        transformed[name] = max(-10.0, min(10.0, z_score))

    return transformed
