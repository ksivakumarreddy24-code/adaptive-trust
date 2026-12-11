"""Convert gateway observations into a privacy-minimised ML feature vector."""

from collections.abc import Mapping
from typing import Any

from ml.dataset_schema import validate_features


def build_features(event: Mapping[str, Any]) -> dict[str, float]:
    """
    Build the fixed ML feature vector.

    Only numeric behaviour features are retained. Do not pass email addresses,
    names, raw IP addresses, session tokens, or medical-record contents here.
    Missing optional observations use conservative zero defaults.
    """
    raw: dict[str, Any] = {
        "request_hour": event.get("request_hour", 0),
        "requests_last_minute": event.get("requests_last_minute", 0),
        "failed_verifications": event.get("failed_verifications", 0),
        "device_age_days": event.get("device_age_days", 0),
        "ip_change_count": event.get("ip_change_count", 0),
        "location_change_km": event.get("location_change_km", 0),
        "sensitive_access_count": event.get("sensitive_access_count", 0),
        "new_device": event.get("new_device", False),
    }

    features: dict[str, float] = {
        "request_hour": float(raw["request_hour"]),
        "requests_last_minute": float(raw["requests_last_minute"]),
        "failed_verifications": float(raw["failed_verifications"]),
        "device_age_days": float(raw["device_age_days"]),
        "ip_change_count": float(raw["ip_change_count"]),
        "location_change_km": float(raw["location_change_km"]),
        "sensitive_access_count": float(raw["sensitive_access_count"]),
        "new_device": float(raw["new_device"]),
    }

    return validate_features(features)