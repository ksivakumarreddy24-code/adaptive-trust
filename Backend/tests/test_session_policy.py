
from datetime import datetime, timedelta, timezone

from session_policy import evaluate_session_policy


def test_active_session_is_valid():
    now = datetime.now(timezone.utc)

    result = evaluate_session_policy(
        last_activity=now - timedelta(minutes=5),
        expires_at=now + timedelta(hours=7),
        current_time=now,
    )

    assert result["valid"] is True
    assert result["reason"] is None


def test_idle_session_expires():
    now = datetime.now(timezone.utc)

    result = evaluate_session_policy(
        last_activity=now - timedelta(minutes=31),
        expires_at=now + timedelta(hours=7),
        current_time=now,
    )

    assert result["valid"] is False
    assert result["reason"] == "Session idle timeout"


def test_absolute_session_expiry():
    now = datetime.now(timezone.utc)

    result = evaluate_session_policy(
        last_activity=now - timedelta(minutes=5),
        expires_at=now,
        current_time=now,
    )

    assert result["valid"] is False
    assert result["reason"] == "Session expired"


def test_idle_timeout_boundary():
    now = datetime.now(timezone.utc)

    result = evaluate_session_policy(
        last_activity=now - timedelta(minutes=30),
        expires_at=now + timedelta(hours=1),
        current_time=now,
    )

    assert result["valid"] is False
    assert result["reason"] == "Session idle timeout"
