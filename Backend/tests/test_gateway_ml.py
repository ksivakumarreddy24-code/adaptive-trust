from uuid import uuid4

import pytest

import gateway
from ml.model_registry import ModelArtifactError


def test_missing_model_falls_back_to_rules(monkeypatch) -> None:
    def missing_model(event):
        raise FileNotFoundError("model missing")

    monkeypatch.setattr(gateway, "predict_anomaly", missing_model)

    assert gateway.get_optional_ml_assessment({"request_hour": 10}) is None


def test_invalid_model_falls_back_to_rules(monkeypatch) -> None:
    def invalid_model(event):
        raise ModelArtifactError("invalid model")

    monkeypatch.setattr(gateway, "predict_anomaly", invalid_model)

    assert gateway.get_optional_ml_assessment({"request_hour": 10}) is None


def test_valid_model_returns_ml_assessment(monkeypatch) -> None:
    expected = {
        "available": True,
        "anomaly_score": 10.0,
        "is_anomaly": False,
    }

    monkeypatch.setattr(
        gateway,
        "predict_anomaly",
        lambda event: expected,
    )

    result = gateway.get_optional_ml_assessment({"request_hour": 10})

    assert result == expected


def test_unavailable_prediction_returns_none(monkeypatch) -> None:
    monkeypatch.setattr(
        gateway,
        "predict_anomaly",
        lambda event: {"available": False},
    )

    assert gateway.get_optional_ml_assessment({"request_hour": 10}) is None


class FakeCursor:
    def __init__(self):
        self.query = ""
        self.params = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params):
        self.query = query
        self.params = params

    def fetchone(self) -> tuple[int, int] | None:
        return (17, 14)


class FakeConnection:
    def __init__(self):
        self.last_cursor = None

    def cursor(self):
        self.last_cursor = FakeCursor()
        return self.last_cursor


def test_gateway_ml_event_uses_rolling_request_count() -> None:
    connection = FakeConnection()
    organisation_id = uuid4()
    session_id = uuid4()

    event = gateway.build_gateway_ml_event(
        connection=connection,
        organisation_id=organisation_id,
        session_id=session_id,
        signals={},
    )

    assert event["requests_last_minute"] == 17
    assert event["request_hour"] == 14
    assert connection.last_cursor is not None
    assert connection.last_cursor.params == (
        organisation_id,
        session_id,
    )


def test_gateway_ml_event_rejects_missing_session() -> None:
    class MissingSessionCursor(FakeCursor):
        def fetchone(self) -> tuple[int, int] | None:
            return None

    class MissingSessionConnection:
        def cursor(self):
            return MissingSessionCursor()

    with pytest.raises(ValueError, match="Active session not found"):
        gateway.build_gateway_ml_event(
            connection=MissingSessionConnection(),
            organisation_id=uuid4(),
            session_id=uuid4(),
            signals={},
        )
