"""Unit tests for ml/isolation_forest_evaluator.py (offline benchmarking only).

These tests do NOT touch a database. They call ``benchmark_mad``,
``benchmark_isolation_forest`` and ``compare`` directly against the
shipped baseline dataset and synthetic attack set, verifying the
resulting metric dictionaries have the expected shape and that the
MAD detector flags at least one attack.

Run from the Backend directory: python -m pytest tests/test_ml_isolation_forest_evaluator.py -v
"""

from __future__ import annotations

import os

# Follow the project test pattern even though no DB connection is needed.
# Set the database name BEFORE importing the application.
os.environ["DB_NAME"] = "adaptivetrust_test"

from ml.isolation_forest_evaluator import (  # noqa: E402
    benchmark_isolation_forest,
    benchmark_mad,
    compare,
)


def _sklearn_installed() -> bool:
    try:
        import sklearn  # noqa: F401
    except ImportError:
        return False
    return True


def test_benchmark_mad_returns_metrics() -> None:
    """benchmark_mad() returns metrics with the expected keys.

    Precision and recall must both be > 0 because the MAD detector flags
    at least one synthetic attack event in ATTACK_EVENTS.
    """
    result = benchmark_mad()

    expected_keys = {
        "algorithm",
        "precision",
        "recall",
        "tp",
        "fp",
        "tn",
        "fn",
        "attack_scores",
    }
    assert expected_keys.issubset(result.keys()), (
        f"Missing keys: {expected_keys - set(result.keys())}"
    )

    assert result["algorithm"] == "robust_mad_v1", result
    assert result["precision"] > 0, result
    assert result["recall"] > 0, result

    # attack_scores is a non-empty list of per-attack anomaly scores.
    assert isinstance(result["attack_scores"], list)
    assert len(result["attack_scores"]) > 0


def test_benchmark_isolation_forest_handles_missing_sklearn() -> None:
    """If sklearn is missing, result has available=False; otherwise full metrics."""
    result = benchmark_isolation_forest()

    if not _sklearn_installed():
        assert result["available"] is False, result
        assert "reason" in result
    else:
        assert result["algorithm"] == "isolation_forest", result
        assert result["available"] is True, result
        assert "tp" in result
        assert isinstance(result["tp"], int)


def test_compare_returns_both_algorithms() -> None:
    """compare() returns both 'mad' and 'isolation_forest' keys."""
    result = compare()

    assert "mad" in result
    assert "isolation_forest" in result
    # Sanity-check the nested MAD payload is the same shape as the direct call.
    assert result["mad"]["algorithm"] == "robust_mad_v1"
