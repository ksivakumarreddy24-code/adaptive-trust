
"""Safe local JSON model registry."""

import json
import os
from math import isfinite
from pathlib import Path
from typing import Any

from ml.dataset_schema import FEATURE_NAMES

DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "ml_models"
    / "anomaly_model.json"
)


class ModelArtifactError(ValueError):
    """Raised when a stored ML model is invalid or incompatible."""


def validate_model(model: dict[str, Any]) -> None:
    """Validate model structure and all values used during prediction."""
    if not isinstance(model, dict):
        raise ModelArtifactError("Model artifact must be a JSON object")

    if isinstance(model.get("model_version"), bool) or model.get("model_version") != 1:
        raise ModelArtifactError("Unsupported anomaly model version")

    names = model.get("feature_names")
    if not isinstance(names, (list, tuple)) or tuple(names) != FEATURE_NAMES:
        raise ModelArtifactError("Model feature schema does not match this application")

    for key in ("medians", "scales"):
        values = model.get(key)

        if not isinstance(values, dict):
            raise ModelArtifactError(f"Model is missing {key}")

        if set(values) != set(FEATURE_NAMES):
            raise ModelArtifactError(f"Model {key} does not match the feature schema")

        for name in FEATURE_NAMES:
            value = values[name]

            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ModelArtifactError(f"Invalid {key} value for {name}")

            if not isfinite(value):
                raise ModelArtifactError(f"Non-finite {key} value for {name}")

            if key == "scales" and value <= 0:
                raise ModelArtifactError(f"Scale must be positive for {name}")

    threshold = model.get("distance_threshold")
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not isfinite(threshold)
        or threshold <= 0
    ):
        raise ModelArtifactError("Invalid model distance threshold")

    sample_count = model.get("sample_count")
    if (
        isinstance(sample_count, bool)
        or not isinstance(sample_count, int)
        or sample_count < 1
    ):
        raise ModelArtifactError("Invalid model sample count")


def save_model(
    model: dict[str, Any],
    path: str | Path = DEFAULT_MODEL_PATH,
) -> Path:
    """Write a validated model atomically."""
    validate_model(model)

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(model, file, indent=2, sort_keys=True)
        file.flush()
        os.fsync(file.fileno())

    temporary.replace(destination)
    return destination


def load_model(
    path: str | Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    """Load and validate a trained model."""
    source = Path(path)

    # Keep FileNotFoundError distinct so the gateway can identify
    # the normal situation where no model has been trained yet.
    with source.open("r", encoding="utf-8") as file:
        try:
            model = json.load(file)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ModelArtifactError("Model artifact is not valid JSON") from error

    if not isinstance(model, dict):
        raise ModelArtifactError("Model artifact must contain a JSON object")

    validate_model(model)
    return model
