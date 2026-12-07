"""Safe local JSON model registry."""

import json
import os
from pathlib import Path
from typing import Any

from ml.dataset_schema import FEATURE_NAMES

DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "ml_models"
    / "anomaly_model.json"
)


def validate_model(model: dict[str, Any]) -> None:
    """Reject incompatible or incomplete model artifacts."""
    if model.get("model_version") != 1:
        raise ValueError("Unsupported anomaly model version")

    if tuple(model.get("feature_names", ())) != FEATURE_NAMES:
        raise ValueError("Model feature schema does not match this application")

    for key in ("medians", "scales"):
        values = model.get(key)
        if not isinstance(values, dict):
            raise ValueError(f"Model is missing {key}")
        if any(name not in values for name in FEATURE_NAMES):
            raise ValueError(f"Model {key} is incomplete")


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
    with source.open("r", encoding="utf-8") as file:
        model = json.load(file)

    if not isinstance(model, dict):
        raise ValueError("Model artifact must contain a JSON object")

    validate_model(model)
    return model
