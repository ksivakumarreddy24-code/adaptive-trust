from uuid import uuid4

from fastapi.testclient import TestClient
from rate_limiter import record_failed_login_attempt

from database import get_connection
from main import app
from rate_limiter import (
    check_login_rate_limit,
    clear_login_rate_limit,
)

def test_security_headers() -> None:
    client = TestClient(app)

    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"
    assert "camera=()" in response.headers["Permissions-Policy"]

def test_login_rate_limit_blocks_excess_attempts() -> None:
    organisation_id = uuid4()
    email = f"rate-test-{uuid4().hex}@adaptive.test"
    client_ip = "198.51.100.77"

    with get_connection() as connection:

        # Checking a limit must not increment attempts.
        for _ in range(6):
            assert check_login_rate_limit(
                connection,
                organisation_id,
                email,
                client_ip,
            ) == 0

        # Record five failed login attempts.
        for attempt in range(5):
            retry_after = record_failed_login_attempt(
                connection,
                organisation_id,
                email,
                client_ip,
            )

            if attempt < 4:
                assert retry_after == 0

        # The next login must be blocked.
        assert check_login_rate_limit(
            connection,
            organisation_id,
            email,
            client_ip,
        ) > 0

        # Successful authentication clears the account/IP bucket.
        clear_login_rate_limit(
            connection,
            organisation_id,
            email,
            client_ip,
        )

        assert check_login_rate_limit(
            connection,
            organisation_id,
            email,
            client_ip,
        ) == 0