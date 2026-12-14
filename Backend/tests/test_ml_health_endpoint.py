"""Smoke test for the new /platform/ml/health endpoint.

This test needs a real adaptivetrust_test database plus a bootstrapped
platform super admin session, because the endpoint authenticates via the
platform-admin pathway and reads from ``ml_model_runs`` / ``security_events``.

The model artifact is the real one shipped in Backend/ml_models/anomaly_model.json,
so ``artifact_exists`` must be True.

Run from the Backend directory: python -m pytest tests/test_ml_health_endpoint.py -v
"""

from __future__ import annotations

import os
from typing import Any, Generator
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

# Set the database name AND the bootstrap secret BEFORE importing the
# application so every connection targets the test DB and the bootstrap
# endpoint has a known valid secret to compare against.
# Set the database name BEFORE importing the application.
os.environ["DB_NAME"] = "adaptivetrust_test"
os.environ["PLATFORM_ADMIN_BOOTSTRAP_SECRET"] = "x" * 40

from database import get_connection  # noqa: E402
from main import app  # noqa: E402


PLATFORM_PASSWORD = "PlatformAdmin-Test-Password-2026!"


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """Provide an in-process HTTP client for the FastAPI application."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def platform_token(client: TestClient) -> dict[str, Any]:
    """Bootstrap a platform super admin and return its auth headers.

    Teardown wipes the platform_admin tables so the test suite can be
    re-run against the same adaptivetrust_test database.
    """
    # Safety guard: refuse to run against any non-test database.
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            current_database = cur.fetchone()[0]
            if current_database != "adaptivetrust_test":
                pytest.fail(
                    "Safety stop: tests must use adaptivetrust_test, "
                    f"but connected to {current_database!r}."
                )
            # Ensure a clean slate.
            cur.execute("DELETE FROM platform_admin_security_events")
            cur.execute("DELETE FROM platform_admin_sessions")
            cur.execute("DELETE FROM platform_admins")

    email = f"ml-health-{uuid4().hex[:12]}@adaptive.test"
    bootstrap = client.post(
        "/platform/bootstrap",
        json={
            "bootstrap_secret": "x" * 40,
            "full_name": "ML Health Admin",
            "email": email,
            "password": PLATFORM_PASSWORD,
        },
    )
    assert bootstrap.status_code == 201, bootstrap.text

    login = client.post(
        "/platform/login",
        json={"email": email, "password": PLATFORM_PASSWORD},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]

    yield {"headers": {"Authorization": f"Bearer {token}"}, "email": email}

    # Teardown
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            current_database = cur.fetchone()[0]
            assert current_database == "adaptivetrust_test"
            cur.execute("DELETE FROM platform_admin_security_events")
            cur.execute("DELETE FROM platform_admin_sessions")
            cur.execute("DELETE FROM platform_admins")


def test_platform_ml_health_endpoint(
    client: TestClient, platform_token: dict[str, Any],
) -> None:
    """GET /platform/ml/health returns 200 with the expected health keys.

    artifact_exists must be True because a real model artifact is shipped
    at Backend/ml_models/anomaly_model.json.
    """
    response = client.get("/platform/ml/health", headers=platform_token["headers"])
    assert response.status_code == 200, response.text

    body = response.json()
    # Required keys per the spec.
    assert "artifact_exists" in body, body
    assert "validated" in body, body
    assert "feature_names" in body, body
    # The shipped artifact must be present on disk.
    assert body["artifact_exists"] is True, body
