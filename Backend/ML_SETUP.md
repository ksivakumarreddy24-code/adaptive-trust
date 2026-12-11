# AdaptiveTrust ML baseline

This batch adds a privacy-minimised, robust-statistics anomaly detector.

## Files

- `ml/dataset_schema.py`: fixed feature schema and validation.
- `ml/feature_builder.py`: converts request observations to numeric features.
- `ml/preprocessing.py`: median/MAD scaling.
- `ml/anomaly_detector.py`: explainable anomaly score.
- `ml/model_trainer.py`: trains from reviewed, known-normal observations.
- `ml/model_registry.py`: validates and atomically saves/loads JSON model artifacts.
- `ml/predictor.py`: prediction API.
- `ml/data_collector.py`: optional JSONL collection of numeric features only.
- `ml/model_evaluator.py`: labelled evaluation metrics.

## Important

This is an initial statistical anomaly-detection baseline, not a production-
validated ML model and not an attack probability. Train only with reviewed
normal events. Do not collect names, emails, raw IP addresses, session tokens,
or medical-record content in the training dataset.

## Run tests

From `Backend/`:

```bash
python -m pytest tests/test_feature_builder.py tests/test_anomaly_detector.py tests/test_ml_predictor.py -v
```

No additional third-party package is required for this baseline.
