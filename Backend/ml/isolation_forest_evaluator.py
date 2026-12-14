"""Offline evaluator comparing the deployed MAD detector with Isolation Forest.

This module is for RESEARCH and BENCHMARKING only. The production gateway
uses ``ml/predictor.py`` (which calls the robust MAD detector) because:

* MAD has no third-party dependency and works without sklearn.
* MAD's decision is explainable (top-3 contributing features returned).
* The 8-feature schema is locked in ``ml/dataset_schema.py`` and validated by
  ``ml/model_registry.py``; switching the deployed algorithm would break the
  model artifact contract.

Isolation Forest is benchmarked here against the SAME baseline + a synthetic
labeled attack set so we can quantify whether the additional complexity would
buy better detection. The result is printed to stdout and may be recorded in
``ml_model_runs.evaluation`` when ``train_ml_model.py --evaluate`` is
extended to call it.

Usage:
    python -m ml.isolation_forest_evaluator
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from ml.baseline_dataset import DATASET_VERSION, load_jsonl
from ml.dataset_schema import FEATURE_NAMES
from ml.model_registry import DEFAULT_MODEL_PATH, load_model
from ml.predictor import predict_anomaly

logger = logging.getLogger(__name__)

# Synthetic labeled attack patterns (same set used by train_ml_model.py --evaluate).
ATTACK_EVENTS = [
    {"request_hour": 3, "requests_last_minute": 240, "failed_verifications": 18,
     "device_age_days": 0, "ip_change_count": 9, "location_change_km": 9500.0,
     "sensitive_access_count": 50, "new_device": 1, "label": 1},
    {"request_hour": 23, "requests_last_minute": 180, "failed_verifications": 12,
     "device_age_days": 1, "ip_change_count": 4, "location_change_km": 0.0,
     "sensitive_access_count": 30, "new_device": 1, "label": 1},
    {"request_hour": 2, "requests_last_minute": 60, "failed_verifications": 0,
     "device_age_days": 200, "ip_change_count": 0, "location_change_km": 0.0,
     "sensitive_access_count": 0, "new_device": 0, "label": 1},
]


def _row_vector(event: dict[str, Any]) -> list[float]:
    return [float(event.get(name, 0)) for name in FEATURE_NAMES]


def benchmark_mad(model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Run the deployed MAD detector against baseline + synthetic attacks."""
    model = load_model(model_path)
    baseline = load_jsonl()
    normal_results = []
    for event in baseline:
        result = predict_anomaly(event, model=model)
        normal_results.append({
            "is_anomaly": bool(result.get("is_anomaly")),
            "anomaly_score": float(result.get("anomaly_score", 0)),
        })
    attack_results = []
    for event in ATTACK_EVENTS:
        result = predict_anomaly(event, model=model)
        attack_results.append({
            "is_anomaly": bool(result.get("is_anomaly")),
            "anomaly_score": float(result.get("anomaly_score", 0)),
        })

    fp = sum(1 for r in normal_results if r["is_anomaly"])
    tp = sum(1 for r in attack_results if r["is_anomaly"])
    tn = len(normal_results) - fp
    fn = len(attack_results) - tp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return {
        "algorithm": "robust_mad_v1",
        "model_path": str(model_path),
        "dataset_version": DATASET_VERSION,
        "baseline_size": len(normal_results),
        "attack_size": len(attack_results),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fp / max(1, len(normal_results)), 4),
        "attack_scores": [r["anomaly_score"] for r in attack_results],
    }


def benchmark_isolation_forest() -> dict[str, Any]:
    """Benchmark sklearn's Isolation Forest on the same data (optional)."""
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return {
            "algorithm": "isolation_forest",
            "available": False,
            "reason": "scikit-learn not installed",
        }

    baseline = load_jsonl()
    X_normal = [_row_vector(e) for e in baseline]
    X_attack = [_row_vector(e) for e in ATTACK_EVENTS]

    # Fit on normal data only; contamination=0.05 mirrors the MAD 95th-percentile threshold.
    clf = IsolationForest(n_estimators=120, contamination=0.05,
                          random_state=20261214, n_jobs=1)
    clf.fit(X_normal)

    normal_pred = clf.predict(X_normal)  # +1 = inlier, -1 = outlier
    attack_pred = clf.predict(X_attack)
    normal_scores = clf.decision_function(X_normal)
    attack_scores = clf.decision_function(X_attack)

    fp = int(sum(1 for p in normal_pred if p == -1))
    tp = int(sum(1 for p in attack_pred if p == -1))
    tn = len(normal_pred) - fp
    fn = len(attack_pred) - tp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return {
        "algorithm": "isolation_forest",
        "available": True,
        "n_estimators": 120,
        "contamination": 0.05,
        "baseline_size": len(normal_pred),
        "attack_size": len(attack_pred),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fp / max(1, len(normal_pred)), 4),
        "attack_scores": [round(float(s), 4) for s in attack_scores],
        "normal_score_mean": round(float(sum(normal_scores) / max(1, len(normal_scores))), 4),
    }


def compare() -> dict[str, Any]:
    """Compare MAD vs Isolation Forest head-to-head on the same dataset."""
    mad = benchmark_mad()
    iso = benchmark_isolation_forest()
    return {
        "mad": mad,
        "isolation_forest": iso,
        "winner_precision": (
            "mad" if mad["precision"] >= iso.get("precision", 0) else "isolation_forest"
            if iso.get("available") else "mad"
        ),
        "winner_recall": (
            "mad" if mad["recall"] >= iso.get("recall", 0) else "isolation_forest"
            if iso.get("available") else "mad"
        ),
        "note": (
            "Comparison uses a synthetic attack set, not real production traffic. "
            "Use these numbers to decide whether to add Isolation Forest as a "
            "second detector in a future model_version=2 artifact."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
