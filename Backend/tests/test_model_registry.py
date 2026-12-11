import json
from pathlib import Path

import pytest

from ml.dataset_schema import FEATURE_NAMES
from ml.model_registry import (
    ModelArtifactError,
    load_model,
    save_model,
    validate_model,
)


def valid_model() -> dict:
    return {
        "model_version": 1,
        "feature_names": list(FEATURE_NAMES),
        "medians": {name: 0.0 for name in FEATURE_NAMES},
        "scales": {name: 1.0 for name in FEATURE_NAMES},
        "distance_threshold": 2.5,
        "sample_count": 12,
    }


def test_valid_model_can_be_saved_and_loaded(tmp_path: Path) -> None:
    path = tmp_path / "model.json"

    save_model(valid_model(), path)
    loaded = load_model(path)

    assert loaded["model_version"] == 1
    assert loaded["sample_count"] == 12


def test_missing_model_keeps_file_not_found_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_model(tmp_path / "missing.json")


def test_corrupt_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.json"
    path.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(ModelArtifactError):
        load_model(path)


def test_wrong_feature_schema_is_rejected() -> None:
    model = valid_model()
    model["feature_names"] = ["wrong_feature"]

    with pytest.raises(ModelArtifactError):
        validate_model(model)


@pytest.mark.parametrize(
    ("field", "feature", "value"),
    [
        ("medians", "request_hour", float("nan")),
        ("medians", "request_hour", float("inf")),
        ("scales", "request_hour", 0),
        ("scales", "request_hour", -1),
        ("medians", "request_hour", "invalid"),
    ],
)
def test_invalid_model_numeric_values_are_rejected(
    field: str,
    feature: str,
    value: object,
) -> None:
    model = valid_model()
    model[field][feature] = value

    with pytest.raises(ModelArtifactError):
        validate_model(model)


@pytest.mark.parametrize("threshold", [0, -1, float("nan"), float("inf")])
def test_invalid_distance_threshold_is_rejected(threshold: float) -> None:
    model = valid_model()
    model["distance_threshold"] = threshold

    with pytest.raises(ModelArtifactError):
        validate_model(model)


def test_non_object_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "list.json"
    path.write_text(json.dumps([]), encoding="utf-8")

    with pytest.raises(ModelArtifactError):
        load_model(path)
