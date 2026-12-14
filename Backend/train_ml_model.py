"""Train the AdaptiveTrust anomaly detection model from a reviewed baseline.

Usage (from the Backend directory):

    python train_ml_model.py                     # train from ml/baseline_events.jsonl
    python train_ml_model.py --path /path.jsonl  # train from a custom dataset
    python train_ml_model.py --evaluate          # also benchmark against synthetic anomalies

The training data MUST be reviewed, known-normal events. The default dataset
(``ml/baseline_events.jsonl``) is synthetic and is clearly marked as such.

This script:
1. Loads events from JSONL.
2. Calls ``ml.model_trainer.train_model`` to fit the robust scaler and
   persist ``Backend/ml_models/anomaly_model.json`` atomically.
3. Records the training run into the ``ml_model_runs`` audit table (if the
   database is reachable; otherwise the artifact is still saved, but no
   audit row is written).
4. Optionally evaluates detection quality against synthetic attack patterns.

Run from the Backend directory so imports resolve. Requires the same
environment variables as the FastAPI backend (DB_* etc.) for the optional
audit-row write.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ml.baseline_dataset import DATASET_VERSION, load_jsonl
from ml.model_registry import DEFAULT_MODEL_PATH, load_model
from ml.model_trainer import train_model

logger = logging.getLogger("train_ml_model")

# A small set of synthetic attack patterns used ONLY by --evaluate to
# sanity-check that the trained model flags obvious anomalies. These are
# NOT real attack data and NOT training data; they are an offline test set.
ATTACK_PATTERNS = [
    {"request_hour": 3, "requests_last_minute": 240, "failed_verifications": 18,
     "device_age_days": 0, "ip_change_count": 9, "location_change_km": 9500.0,
     "sensitive_access_count": 50, "new_device": 1},  # credential stuffing + impossible travel
    {"request_hour": 23, "requests_last_minute": 180, "failed_verifications": 12,
     "device_age_days": 1, "ip_change_count": 4, "location_change_km": 0.0,
     "sensitive_access_count": 30, "new_device": 1},  # new device + bulk sensitive access
    {"request_hour": 2, "requests_last_minute": 60, "failed_verifications": 0,
     "device_age_days": 200, "ip_change_count": 0, "location_change_km": 0.0,
     "sensitive_access_count": 0, "new_device": 0},  # off-hours scraper
]


def evaluate(model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Run the trained model against synthetic attack patterns and normal events."""
    from ml.predictor import predict_anomaly

    model = load_model(model_path)
    results = []
    for i, attack in enumerate(ATTACK_PATTERNS, start=1):
        result = predict_anomaly(attack, model=model)
        results.append({
            "pattern_id": i,
            "is_anomaly": result.get("is_anomaly"),
            "anomaly_score": result.get("anomaly_score"),
            "distance": result.get("distance"),
            "threshold": result.get("threshold"),
        })
    return {"model_version": model["model_version"], "attack_results": results}


def record_audit_row(model: dict[str, Any], artifact_path: Path, dataset_version: str,
                     evaluation: dict[str, Any] | None, trained_by: str | None) -> bool:
    """Best-effort write of an ml_model_runs audit row."""
    try:
        from database import get_connection
    except Exception:
        return False
    try:
        with get_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ml_model_runs
                  (model_version, algorithm, dataset_version, sample_count,
                   feature_names, distance_threshold, evaluation, artifact_path,
                   trained_by, trained_at, notes)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s::jsonb, %s, %s, %s, %s)
                """,
                (
                    int(model["model_version"]),
                    "robust_mad_v1",
                    dataset_version,
                    int(model["sample_count"]),
                    json.dumps(list(model["feature_names"])),
                    float(model["distance_threshold"]),
                    json.dumps(evaluation or {}),
                    str(artifact_path),
                    trained_by,
                    datetime.now(timezone.utc),
                    "Trained from reviewed baseline. Synthetic dataset; not production traffic.",
                ),
            )
        return True
    except Exception as exc:
        logger.warning("Could not write ml_model_runs audit row: %s", exc)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Train AdaptiveTrust MAD anomaly model")
    parser.add_argument("--path", type=str, default=None,
                        help="Path to JSONL baseline events (default: ml/baseline_events.jsonl)")
    parser.add_argument("--evaluate", action="store_true",
                        help="After training, evaluate against synthetic attack patterns")
    parser.add_argument("--trained-by", type=str, default=None,
                        help="Operator name for the ml_model_runs audit row")
    parser.add_argument("--output", type=str, default=None,
                        help="Output artifact path (default: Backend/ml_models/anomaly_model.json)")
    args = parser.parse_args()

    dataset_path = Path(args.path) if args.path else None
    if dataset_path:
        events = []
        with dataset_path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))
        dataset_version = f"custom:{dataset_path.name}"
    else:
        from ml.baseline_dataset import DATASET_PATH, DATASET_VERSION
        events = load_jsonl(DATASET_PATH)
        dataset_version = DATASET_VERSION

    if not events:
        print("ERROR: no training events found", file=sys.stderr)
        return 2

    print(f"Training on {len(events)} baseline events (dataset={dataset_version})")
    output_path = Path(args.output) if args.output else DEFAULT_MODEL_PATH
    try:
        model = train_model(events, model_path=output_path)
    except Exception as exc:
        print(f"ERROR: training failed: {exc}", file=sys.stderr)
        traceback.print_exc()
        return 1

    print(f"Saved model artifact: {output_path}")
    print(f"  model_version    = {model['model_version']}")
    print(f"  sample_count     = {model['sample_count']}")
    print(f"  trained_at       = {model['trained_at']}")
    print(f"  distance_thresh  = {model['distance_threshold']:.4f}")
    print(f"  feature_names    = {', '.join(model['feature_names'])}")

    evaluation = None
    if args.evaluate:
        evaluation = evaluate(output_path)
        print("\nEvaluation against synthetic attack patterns:")
        for r in evaluation["attack_results"]:
            flag = "ANOMALY" if r["is_anomaly"] else "normal"
            print(f"  pattern {r['pattern_id']}: {flag} "
                  f"(score={r['anomaly_score']}, distance={r['distance']}, threshold={r['threshold']})")

    audit_ok = record_audit_row(model, output_path, dataset_version, evaluation, args.trained_by)
    if audit_ok:
        print("\nAudit row written to ml_model_runs.")
    else:
        print("\nAudit row NOT written (DB unreachable or table missing). Artifact still saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
