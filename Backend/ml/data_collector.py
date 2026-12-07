"""Privacy-minimised JSONL collection for reviewed training observations."""

import json
from pathlib import Path
from typing import Any

from ml.feature_builder import build_features


def append_training_event(
    event: dict[str, Any],
    path: str | Path,
) -> None:
    """
    Append only the numeric feature vector.

    The caller must ensure the event is approved for training and does not
    contain raw identifiers or protected health information.
    """
    features = build_features(event)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    with destination.open("a", encoding="utf-8") as file:
        file.write(json.dumps(features, separators=(",", ":")) + "\n")


def load_training_events(path: str | Path) -> list[dict[str, float]]:
    """Read and validate a JSONL baseline dataset."""
    source = Path(path)
    events: list[dict[str, float]] = []

    with source.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise ValueError("Each row must be an object")
                events.append(build_features(item))
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                raise ValueError(
                    f"Invalid training event on line {line_number}: {exc}"
                ) from exc

    return events
