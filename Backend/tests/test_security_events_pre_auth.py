"""Unit tests for the pre-auth security event logging added to security_events.py.

These tests do NOT hit a real database. They call ``record_security_event``,
``record_platform_event`` and ``record_pre_auth_event`` directly with a mock
connection that records the executed SQL and bound parameters, so we can
verify the SQL target, sensitive-key redaction, and IP enrichment.

Run from the Backend directory: python -m pytest tests/test_security_events_pre_auth.py -v
"""

from __future__ import annotations

import json
import os
from typing import Any

import pytest

# Follow the project test pattern. security_events.py itself does not import
# main/database, but setting DB_NAME keeps every test file uniform and makes
# accidental imports safe.
# Set the database name BEFORE importing the application.
os.environ["DB_NAME"] = "adaptivetrust_test"

from security_events import (  # noqa: E402
    record_platform_event,
    record_pre_auth_event,
    record_security_event,
)


class _RecordingCursor:
    """A fake DB cursor that captures every executed (sql, params) pair."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple]] = []

    def execute(self, sql: str, params: tuple | None = None) -> None:
        self.executed.append((sql, tuple(params or ())))

    def fetchone(self) -> Any:
        return None

    def fetchall(self) -> list[Any]:
        return []

    def __enter__(self) -> "_RecordingCursor":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


class _RecordingConnection:
    """A fake DB connection whose cursor() yields a recording cursor."""

    def __init__(self) -> None:
        self.cursors: list[_RecordingCursor] = []

    def cursor(self) -> _RecordingCursor:
        cur = _RecordingCursor()
        self.cursors.append(cur)
        return cur

    def __enter__(self) -> "_RecordingConnection":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


def _last_execute(conn: _RecordingConnection) -> tuple[str, tuple]:
    """Return the SQL+params from the most recently opened cursor."""
    assert conn.cursors, "Expected at least one cursor to be opened"
    last_cursor = conn.cursors[-1]
    assert last_cursor.executed, "Expected at least one execute() call"
    return last_cursor.executed[-1]


def test_record_security_event_accepts_none_org() -> None:
    """record_security_event with organisation_id=None does not raise (pre-auth events allowed)."""
    conn = _RecordingConnection()

    # Must not raise even though organisation_id is None.
    record_security_event(
        conn,
        organisation_id=None,
        event_type="pre_auth_test",
        risk_score=10,
        decision="deny",
        details={"reason": "no_session"},
    )

    sql, params = _last_execute(conn)
    assert "INSERT INTO security_events" in sql
    # organisation_id is the first bound parameter.
    assert params[0] is None


def test_record_security_event_redacts_sensitive_details() -> None:
    """record_security_event stores redacted values for sensitive keys."""
    conn = _RecordingConnection()

    record_security_event(
        conn,
        organisation_id=None,
        event_type="sensitive_test",
        risk_score=10,
        decision="deny",
        details={"password": "x", "otp": "123", "token": "y", "normal": "ok"},
    )

    _sql, params = _last_execute(conn)
    # The 8th bound parameter is the JSON-serialised details payload.
    details_json = params[7]
    parsed = json.loads(details_json)
    assert parsed["password"] == "[redacted]"
    assert parsed["otp"] == "[redacted]"
    assert parsed["token"] == "[redacted]"
    # Non-sensitive keys survive redaction untouched.
    assert parsed["normal"] == "ok"


def test_record_platform_event_validates_outcome() -> None:
    """record_platform_event with outcome='bogus' raises ValueError."""
    conn = _RecordingConnection()
    with pytest.raises(ValueError):
        record_platform_event(
            conn,
            event_type="platform_test",
            outcome="bogus",
        )


def test_record_pre_auth_event_includes_ip_in_details() -> None:
    """record_pre_auth_event stores the ip inside details."""
    conn = _RecordingConnection()

    record_pre_auth_event(
        conn,
        event_type="pre_auth_with_ip",
        decision="deny",
        risk_score=20,
        ip="192.0.2.42",
        user_agent="TestUA/1.0",
        details={"reason": "blocked"},
    )

    _sql, params = _last_execute(conn)
    details_json = params[7]
    parsed = json.loads(details_json)
    # IP and user_agent are enriched into details by record_pre_auth_event.
    assert parsed["ip"] == "192.0.2.42"
    assert parsed["user_agent"] == "TestUA/1.0"
    # Original details survive alongside the enriched fields.
    assert parsed["reason"] == "blocked"
