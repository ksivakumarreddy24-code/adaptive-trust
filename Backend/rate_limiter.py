
import hashlib
import hmac
from typing import Any
from uuid import UUID

from config import (
    LOGIN_ACCOUNT_IP_MAX_ATTEMPTS,
    LOGIN_IP_MAX_ATTEMPTS,
    LOGIN_RATE_LIMIT_WINDOW_SECONDS,
    get_rate_limit_secret,
)

def _make_key_hash(
    organisation_id: UUID | None,
    identifier_type: str,
    identifier: str,
) -> str:
    """Create a non-reversible HMAC identifier."""

    secret = get_rate_limit_secret()

    organisation = (
        str(organisation_id)
        if organisation_id is not None
        else "global"
    )

    value = (
        f"{organisation}:"
        f"{identifier_type}:"
        f"{identifier.strip().lower()}"
    )

    return hmac.new(
        secret,
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

def _read_bucket(
    connection: Any,
    key_hash: str,
    maximum_attempts: int,
) -> int:
    """Check an existing bucket without incrementing it."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                attempts,
                GREATEST(
                    1,
                    CEIL(
                        EXTRACT(
                            EPOCH FROM (
                                window_started_at
                                + (%s * INTERVAL '1 second')
                                - CURRENT_TIMESTAMP
                            )
                        )
                    )::INTEGER
                )
            FROM login_rate_limits
            WHERE key_hash = %s
              AND window_started_at >
                  CURRENT_TIMESTAMP - (%s * INTERVAL '1 second')
            """,
            (
                LOGIN_RATE_LIMIT_WINDOW_SECONDS,
                key_hash,
                LOGIN_RATE_LIMIT_WINDOW_SECONDS,
            ),
        )

        row = cursor.fetchone()

    if row is None:
        return 0

    attempts, retry_after = row

    if attempts >= maximum_attempts:
        return retry_after

    return 0

def _record_attempt(
    connection: Any,
    key_hash: str,
    maximum_attempts: int,
) -> int:
    """Atomically record one failed authentication attempt."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO login_rate_limits (
                key_hash,
                window_started_at,
                attempts,
                updated_at
            )
            VALUES (
                %s,
                CURRENT_TIMESTAMP,
                1,
                CURRENT_TIMESTAMP
            )
            ON CONFLICT (key_hash)
            DO UPDATE SET
                attempts = CASE
                    WHEN login_rate_limits.window_started_at
                         <= CURRENT_TIMESTAMP
                            - (%s * INTERVAL '1 second')
                    THEN 1
                    ELSE login_rate_limits.attempts + 1
                END,
                window_started_at = CASE
                    WHEN login_rate_limits.window_started_at
                         <= CURRENT_TIMESTAMP
                            - (%s * INTERVAL '1 second')
                    THEN CURRENT_TIMESTAMP
                    ELSE login_rate_limits.window_started_at
                END,
                updated_at = CURRENT_TIMESTAMP
            RETURNING
                attempts,
                GREATEST(
                    1,
                    CEIL(
                        EXTRACT(
                            EPOCH FROM (
                                window_started_at
                                + (%s * INTERVAL '1 second')
                                - CURRENT_TIMESTAMP
                            )
                        )
                    )::INTEGER
                )
            """,
            (
                key_hash,
                LOGIN_RATE_LIMIT_WINDOW_SECONDS,
                LOGIN_RATE_LIMIT_WINDOW_SECONDS,
                LOGIN_RATE_LIMIT_WINDOW_SECONDS,
            ),
        )

        row = cursor.fetchone()

    attempts, retry_after = row

    if attempts > maximum_attempts:
        return retry_after

    return 0

def check_login_rate_limit(
    connection: Any,
    organisation_id: UUID,
    email: str,
    client_ip: str,
) -> int:
    """Check account/IP and global IP limits without recording an attempt."""

    account_ip_hash = _make_key_hash(
        organisation_id,
        "account_ip",
        f"{email}:{client_ip}",
    )

    ip_hash = _make_key_hash(
        None,
        "ip",
        client_ip,
    )

    account_wait = _read_bucket(
        connection,
        account_ip_hash,
        LOGIN_ACCOUNT_IP_MAX_ATTEMPTS,
    )

    ip_wait = _read_bucket(
        connection,
        ip_hash,
        LOGIN_IP_MAX_ATTEMPTS,
    )

    return max(account_wait, ip_wait)

def record_failed_login_attempt(
    connection: Any,
    organisation_id: UUID,
    email: str,
    client_ip: str,
) -> int:
    """Record a failed login against account/IP and global IP buckets."""

    account_ip_hash = _make_key_hash(
        organisation_id,
        "account_ip",
        f"{email}:{client_ip}",
    )

    ip_hash = _make_key_hash(
        None,
        "ip",
        client_ip,
    )

    account_wait = _record_attempt(
        connection,
        account_ip_hash,
        LOGIN_ACCOUNT_IP_MAX_ATTEMPTS,
    )

    ip_wait = _record_attempt(
        connection,
        ip_hash,
        LOGIN_IP_MAX_ATTEMPTS,
    )

    return max(account_wait, ip_wait)

def clear_login_rate_limit(
    connection: Any,
    organisation_id: UUID,
    email: str,
    client_ip: str,
) -> None:
    """Clear the account/IP bucket after successful authentication."""

    account_ip_hash = _make_key_hash(
        organisation_id,
        "account_ip",
        f"{email}:{client_ip}",
    )

    with connection.cursor() as cursor:
        cursor.execute(
            """
            DELETE FROM login_rate_limits
            WHERE key_hash = %s
            """,
            (account_ip_hash,),
        )

def check_public_rate_limit(connection: Any, identifier: str, maximum_attempts: int, window_seconds: int = 900) -> int:
    """Return retry seconds for a public endpoint bucket, or zero when allowed."""
    key_hash = _make_key_hash(None, "public", identifier)
    with connection.cursor() as cursor:
        cursor.execute(
            """SELECT attempts, GREATEST(1, CEIL(EXTRACT(EPOCH FROM
                   (window_started_at + (%s * INTERVAL '1 second') - CURRENT_TIMESTAMP)))::INTEGER)
               FROM login_rate_limits
               WHERE key_hash = %s AND window_started_at > CURRENT_TIMESTAMP - (%s * INTERVAL '1 second')""",
            (window_seconds, key_hash, window_seconds),
        )
        row = cursor.fetchone()
    if row and row[0] >= maximum_attempts:
        return row[1]
    return 0


def record_public_rate_limit_attempt(connection: Any, identifier: str, window_seconds: int = 900) -> None:
    """Increment a hashed public endpoint bucket atomically."""
    key_hash = _make_key_hash(None, "public", identifier)
    with connection.cursor() as cursor:
        cursor.execute(
            """INSERT INTO login_rate_limits (key_hash, window_started_at, attempts, updated_at)
               VALUES (%s, CURRENT_TIMESTAMP, 1, CURRENT_TIMESTAMP)
               ON CONFLICT (key_hash) DO UPDATE SET
                 attempts = CASE WHEN login_rate_limits.window_started_at <= CURRENT_TIMESTAMP - (%s * INTERVAL '1 second') THEN 1 ELSE login_rate_limits.attempts + 1 END,
                 window_started_at = CASE WHEN login_rate_limits.window_started_at <= CURRENT_TIMESTAMP - (%s * INTERVAL '1 second') THEN CURRENT_TIMESTAMP ELSE login_rate_limits.window_started_at END,
                 updated_at = CURRENT_TIMESTAMP""",
            (key_hash, window_seconds, window_seconds),
        )


def clear_public_rate_limit(connection: Any, identifier: str) -> None:
    """Clear a public endpoint bucket after a successful authentication."""
    key_hash = _make_key_hash(None, "public", identifier)
    with connection.cursor() as cursor:
        cursor.execute("DELETE FROM login_rate_limits WHERE key_hash = %s", (key_hash,))
