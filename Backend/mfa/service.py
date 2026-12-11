import hashlib
from multiprocessing.dummy import connection
import secrets
from typing import Any
from urllib.parse import quote
from policies import get_organisation_policy

from database import get_connection, hash_token
from mfa.config import (
    MFA_CHALLENGE_EXPIRY_SECONDS,
    MFA_MAX_ATTEMPTS,
)
from mfa.crypto import encrypt_secret, decrypt_secret
from mfa.otp import (
    generate_secret,
    verify_totp,
    build_otpauth_uri,
)


def is_mfa_enabled(
    connection: Any,
    organisation_id: Any,
    user_id: Any,
) -> bool:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT enabled
            FROM user_mfa
            WHERE organisation_id = %s
              AND user_id = %s
            """,
            (organisation_id, user_id),
        )

        row = cursor.fetchone()

    return row is not None and row[0] is True


def setup_mfa(
    connection: Any,
    organisation_id: Any,
    user_id: Any,
    email: str,
) -> dict | None:
    """Create or replace a pending MFA enrollment secret."""

    secret = generate_secret()
    encrypted_secret = encrypt_secret(secret)

    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO user_mfa (
                organisation_id,
                user_id,
                encrypted_secret,
                enabled,
                last_used_step
            )
            VALUES (%s, %s, %s, FALSE, NULL)

            ON CONFLICT (organisation_id, user_id)
            DO UPDATE SET
                encrypted_secret = EXCLUDED.encrypted_secret,
                enabled = FALSE,
                last_used_step = NULL,
                updated_at = CURRENT_TIMESTAMP

            WHERE user_mfa.enabled = FALSE

            RETURNING user_id
            """,
            (
                organisation_id,
                user_id,
                encrypted_secret,
            ),
        )

        result = cursor.fetchone()

    if result is None:
        return None

    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(
            secret,
            email,
        ),
    }


def enable_mfa(
    connection: Any,
    organisation_id: Any,
    user_id: Any,
    code: str,
) -> bool:
    """Verify initial code and activate MFA enrollment."""

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT encrypted_secret
            FROM user_mfa
            WHERE organisation_id = %s
              AND user_id = %s
              AND enabled = FALSE
            FOR UPDATE
            """,
            (organisation_id, user_id),
        )

        row = cursor.fetchone()

        if row is None:
            return False

        secret = decrypt_secret(row[0])
        matched_step = verify_totp(secret, code)

        if matched_step is None:
            return False

        cursor.execute(
            """
            UPDATE user_mfa
            SET enabled = TRUE,
                last_used_step = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE organisation_id = %s
              AND user_id = %s
              AND enabled = FALSE
            RETURNING user_id
            """,
            (
                matched_step,
                organisation_id,
                user_id,
            ),
        )

        return cursor.fetchone() is not None


def create_login_challenge(
    connection: Any,
    organisation_id: Any,
    user_id: Any,
    device_id: Any,
    require_device_approval: bool = True,
) -> dict | None:
    """
    Create a short-lived pre-authentication challenge.

    This does not create a session or issue an access token.
    """

    challenge_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        challenge_token.encode("utf-8")
    ).hexdigest()

    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO mfa_login_challenges (
                organisation_id,
                user_id,
                device_id,
                token_hash,
                expires_at
            )
            SELECT
                u.organisation_id,
                u.id,
                d.id,
                %s,
                CURRENT_TIMESTAMP
                    + (%s * INTERVAL '1 second')
            FROM users u
            JOIN devices d
              ON d.user_id = u.id
             AND d.organisation_id = u.organisation_id
            WHERE u.organisation_id = %s
              AND u.id = %s
              AND d.id = %s
              AND u.is_active = TRUE
              AND (
                  d.status = 'active'
                  OR (%s = FALSE AND d.status = 'pending')
              )
              AND EXISTS (
                  SELECT 1
                  FROM user_mfa m
                  WHERE m.organisation_id = u.organisation_id
                    AND m.user_id = u.id
                    AND m.enabled = TRUE
              )
            RETURNING id, expires_at
            """,
            (
                token_hash,
                MFA_CHALLENGE_EXPIRY_SECONDS,
                organisation_id,
                user_id,
                device_id,
                require_device_approval,
            ),
        )

        row = cursor.fetchone()

    if row is None:
        return None

    return {
        "mfa_required": True,
        "challenge_id": str(row[0]),
        "challenge_token": challenge_token,
        "expires_at": row[1].isoformat(),
        "message": "Enter your authenticator code",
    }


def verify_login_challenge(
    challenge_id: Any,
    challenge_token: str,
    code: str,
) -> dict | None:
    """
    Verify an MFA login challenge.

    Challenge consumption, TOTP replay protection and session
    creation happen in the same database transaction.
    """

    supplied_hash = hashlib.sha256(
        challenge_token.encode("utf-8")
    ).hexdigest()

    with get_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    c.organisation_id,
                    c.user_id,
                    c.device_id,
                    c.attempts,
                    m.encrypted_secret,
                    m.last_used_step,
                    d.status
                FROM mfa_login_challenges c
                JOIN user_mfa m
                  ON m.organisation_id = c.organisation_id
                 AND m.user_id = c.user_id
                 AND m.enabled = TRUE
                JOIN users u
                  ON u.organisation_id = c.organisation_id
                 AND u.id = c.user_id
                JOIN devices d
                  ON d.organisation_id = c.organisation_id
                 AND d.id = c.device_id
                 AND d.user_id = c.user_id
                WHERE c.id = %s
                  AND c.token_hash = %s
                  AND c.consumed_at IS NULL
                  AND c.expires_at > CURRENT_TIMESTAMP
                  AND c.attempts < %s
                  AND u.is_active = TRUE
                FOR UPDATE OF c, m
                """,
                (
                    challenge_id,
                    supplied_hash,
                    MFA_MAX_ATTEMPTS,
                ),
            )

            row = cursor.fetchone()

            if row is None:
                return None

            (
                organisation_id,
                user_id,
                device_id,
                attempts,
                encrypted_secret,
                last_used_step,
                device_status,
            ) = row
                        # Lock the user before changing sessions.
            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE organisation_id = %s
                  AND id = %s
                  AND is_active = TRUE
                FOR UPDATE
                """,
                (organisation_id, user_id),
            )

            if cursor.fetchone() is None:
                return None

            # Lock and re-check the device.
            cursor.execute(
                """
                SELECT status
                FROM devices
                WHERE organisation_id = %s
                  AND user_id = %s
                  AND id = %s
                FOR UPDATE
                """,
                (organisation_id, user_id, device_id),
            )

            device_row = cursor.fetchone()

            if device_row is None:
                return None

            device_status = device_row[0]
            organisation_policy = get_organisation_policy(
                connection,
                organisation_id,
            )

            if (
                organisation_policy["require_device_approval"]
                and device_status != "active"
            ):
                return None

            secret = decrypt_secret(encrypted_secret)
            matched_step = verify_totp(secret, code)

            if (
                matched_step is None
                or (
                    last_used_step is not None
                    and matched_step <= last_used_step
                )
            ):
                cursor.execute(
                    """
                    UPDATE mfa_login_challenges
                    SET attempts = attempts + 1,
                        consumed_at = CASE
                            WHEN attempts + 1 >= %s
                            THEN CURRENT_TIMESTAMP
                            ELSE consumed_at
                        END
                    WHERE id = %s
                    """,
                    (
                        MFA_MAX_ATTEMPTS,
                        challenge_id,
                    ),
                )

                return None

            # Consume the challenge.
            cursor.execute(
                """
                UPDATE mfa_login_challenges
                SET consumed_at = CURRENT_TIMESTAMP
                WHERE id = %s
                  AND consumed_at IS NULL
                RETURNING id
                """,
                (challenge_id,),
            )

            if cursor.fetchone() is None:
                return None

            # Save the TOTP time step to prevent code replay.
            cursor.execute(
                """
                UPDATE user_mfa
                SET last_used_step = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE organisation_id = %s
                  AND user_id = %s
                  AND enabled = TRUE
                """,
                (
                    matched_step,
                    organisation_id,
                    user_id,
                ),
            )
            # Revoke previous active sessions.
            cursor.execute(
                """
                UPDATE sessions
                SET status = 'revoked',
                    revoked_at = CURRENT_TIMESTAMP
                WHERE organisation_id = %s
                  AND user_id = %s
                  AND status = 'active'
                """,
                (organisation_id, user_id),
            )
            # Create a normal authenticated session.
            session_token = secrets.token_urlsafe(32)
            token_hash = hash_token(session_token)

            cursor.execute(
                """
                INSERT INTO sessions (
                    organisation_id,
                    user_id,
                    device_id,
                    token_hash,
                    status,
                    created_at,
                    last_activity,
                    expires_at
                )
                SELECT
                    u.organisation_id,
                    u.id,
                    d.id,
                    %s,
                    'active',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + (%s * INTERVAL '1 hour')
                FROM users u
                JOIN devices d
                  ON d.organisation_id = u.organisation_id
                 AND d.user_id = u.id
                WHERE u.organisation_id = %s
                  AND u.id = %s
                  AND d.id = %s
                  AND u.is_active = TRUE
                  AND (
                      d.status = 'active'
                      OR (
                          %s = FALSE
                          AND d.status = 'pending'
                      )
                  )
                RETURNING id, expires_at
                """,
                (
                    token_hash,
                    organisation_policy["absolute_session_hours"],
                    organisation_id,
                    user_id,
                    device_id,
                    organisation_policy["require_device_approval"],
                ),
            )

            session = cursor.fetchone()

            if session is None:
                return None

            return {
                "message": "MFA verification successful",
                "session_id": str(session[0]),
                "session_token": session_token,
                "expires_at": session[1],
            }