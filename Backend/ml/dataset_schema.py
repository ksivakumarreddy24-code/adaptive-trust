"""Feature schema shared by the AdaptiveTrust ML pipeline."""

from typing import Mapping

FEATURE_NAMES = (
    "request_hour",
    "requests_last_minute",
    "failed_verifications",
    "device_age_days",
    "ip_change_count",
    "location_change_km",
    "sensitive_access_count",
    "new_device",
)

NON_NEGATIVE_FEATURES = (
    "requests_last_minute",
    "failed_verifications",
    "device_age_days",
    "ip_change_count",
    "location_change_km",
    "sensitive_access_count",
)


def validate_features(features: Mapping[str, float]) -> dict[str, float]:
    """Validate and return a complete numeric feature vector."""
    result: dict[str, float] = {}

    for name in FEATURE_NAMES:
        if name not in features:
            raise ValueError(f"Missing feature: {name}")

        value = features[name]
        if isinstance(value, bool):
            number = float(value)
        elif isinstance(value, (int, float)):
            number = float(value)
        else:
            raise ValueError(f"Feature {name} must be numeric")

        if number != number or number in (float("inf"), float("-inf")):
            raise ValueError(f"Feature {name} must be finite")

        result[name] = number

    if not 0 <= result["request_hour"] <= 23:
        raise ValueError("request_hour must be between 0 and 23")

    for name in NON_NEGATIVE_FEATURES:
        if result[name] < 0:
            raise ValueError(f"{name} cannot be negative")

    if result["new_device"] not in (0.0, 1.0):
        raise ValueError("new_device must be 0 or 1")

    return result
