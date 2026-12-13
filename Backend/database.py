
import os
import importlib
import secrets
import hashlib
from pathlib import Path

# Load PostgreSQL driver.
psycopg = importlib.import_module("psycopg")

# Load environment variables from Backend/.env.
# The application can still run if python-dotenv is unavailable,
# provided the environment variables are already configured.
try:
    dotenv = importlib.import_module("dotenv")
    dotenv.load_dotenv(Path(__file__).with_name(".env"))
except ModuleNotFoundError:
    pass


# Check that all required database settings are available.
required_settings = [
    "DB_HOST",
    "DB_PORT",
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
]

missing_settings = [
    setting for setting in required_settings
    if not os.getenv(setting)
]

if missing_settings:
    raise RuntimeError(
        f"Missing database environment variables: {', '.join(missing_settings)}"
    )


def get_connection():
    """Create and return a PostgreSQL database connection."""

    return psycopg.connect(
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT"),
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        connect_timeout=5
    )


def check_database():
    """Check whether the PostgreSQL database is reachable."""

    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                return cursor.fetchone()[0] == 1

    except psycopg.Error:
        return False


# Store a one-way hash of session and invitation tokens instead of the original token.
def hash_token(token):
    """
    Convert a session token into a SHA-256 hash.

    The database stores the hash instead of the original session token.
    """

    return hashlib.sha256(token.encode()).hexdigest()


def register_device(
    organisation_id,
    user_id,
    device_name,
    device_type,
    public_key
):
    """
    Register a device for an active user.

    Newly registered devices receive pending status.
    An administrator must approve the device before login.
    """

    with get_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                INSERT INTO devices (
                    organisation_id, user_id, device_name,
                    device_type, public_key, status
                )
                SELECT %s, id, %s, %s, %s, 'pending'
                FROM users
                WHERE organisation_id = %s
                  AND id = %s
                  AND is_active = TRUE
                RETURNING id, status, registered_at
            """, (
                organisation_id,
                device_name,
                device_type,
                public_key,
                organisation_id,
                user_id
            ))

            return cursor.fetchone()



def create_session(
    organisation_id,
    user_id,
    device_id,
    absolute_session_hours=8,
    require_device_approval=True,
):
    if (
        isinstance(absolute_session_hours, bool)
        or not isinstance(absolute_session_hours, int)
        or not 1 <= absolute_session_hours <= 168
    ):
        raise ValueError("Invalid absolute session duration")

    session_token = secrets.token_urlsafe(32)
    token_hash = hash_token(session_token)

    with get_connection() as connection:
        with connection.cursor() as cursor:

            # Lock the user to serialize concurrent logins.
            cursor.execute(
                """
                SELECT u.id
                FROM users u
                JOIN organisations o ON o.id = u.organisation_id AND o.is_active = TRUE
                WHERE u.organisation_id = %s
                  AND u.id = %s
                  AND u.is_active = TRUE
                FOR UPDATE
                """,
                (organisation_id, user_id),
            )

            if cursor.fetchone() is None:
                return None

            # Verify that this device is eligible.
            cursor.execute(
                """
                SELECT id
                FROM devices
                WHERE organisation_id = %s
                  AND user_id = %s
                  AND id = %s
                  AND (
                      status = 'active'
                      OR (%s = FALSE AND status = 'pending')
                  )
                FOR UPDATE
                """,
                (
                    organisation_id,
                    user_id,
                    device_id,
                    require_device_approval,
                ),
            )

            if cursor.fetchone() is None:
                return None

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

            # Create the new session.
            cursor.execute(
                """
                INSERT INTO sessions (
                    organisation_id, user_id, device_id,
                    token_hash, status, created_at,
                    last_activity, expires_at
                )
                VALUES (
                    %s, %s, %s, %s, 'active',
                    CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + (%s * INTERVAL '1 hour')
                )
                RETURNING id, expires_at
                """,
                (
                    organisation_id,
                    user_id,
                    device_id,
                    token_hash,
                    absolute_session_hours,
                ),
            )

            result = cursor.fetchone()

            return {
                "session_id": str(result[0]),
                "expires_at": result[1],
                "session_token": session_token,
            }


def create_challenge(session_id, session_token):
    """
    Generate a temporary challenge for device verification.

    The challenge is valid for 60 seconds.
    Only the hash of its nonce is stored in the database.
    """

    from security import hash_nonce

    token_hash = hash_token(session_token)

    # Generate a cryptographically secure random nonce.
    nonce = secrets.token_urlsafe(32)
    nonce_hash = hash_nonce(nonce)

    with get_connection() as connection:
        with connection.cursor() as cursor:

            # Verify that the session, device and user are all active.
            # Organisation matching prevents cross-organisation access.
            cursor.execute("""
                SELECT s.organisation_id, s.device_id
                FROM sessions s
                JOIN organisations o
                  ON o.id = s.organisation_id AND o.is_active = TRUE
                JOIN devices d
                  ON d.id = s.device_id
                 AND d.organisation_id = s.organisation_id
                JOIN users u
                  ON u.id = s.user_id
                 AND u.organisation_id = s.organisation_id
                WHERE s.id = %s
                  AND s.token_hash = %s
                  AND s.status = 'active'
                  AND s.expires_at > CURRENT_TIMESTAMP
                  AND d.status = 'active'
                  AND u.is_active = TRUE
            """, (session_id, token_hash))

            session = cursor.fetchone()

            # Reject the challenge request if any check fails.
            if session is None:
                return None

            organisation_id, device_id = session

            # Save the hashed nonce with a 60-second expiry.
            cursor.execute("""
                INSERT INTO challenges (
                    organisation_id, session_id, device_id,
                    nonce_hash, created_at, expires_at
                )
                VALUES (
                    %s, %s, %s, %s,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + INTERVAL '60 seconds'
                )
                RETURNING expires_at
            """, (
                organisation_id,
                session_id,
                device_id,
                nonce_hash
            ))

            expires_at = cursor.fetchone()[0]

            # Return the original nonce to the client for signing.
            return {
                "nonce": nonce,
                "expires_at": expires_at
            }


def verify_device_challenge(
    session_id,
    session_token,
    nonce,
    signature
):
    """
    Verify a device's cryptographic signature.

    The challenge must:
    - Belong to the supplied session.
    - Be unused and unexpired.
    - Have an active session, device and user.
    - Have a valid signature from the registered public key.

    A successfully verified challenge is consumed exactly once.
    """

    from security import hash_nonce, verify_challenge

    token_hash = hash_token(session_token)
    nonce_hash = hash_nonce(nonce)

    with get_connection() as connection:
        with connection.cursor() as cursor:

            # Retrieve the challenge only if all associated
            # session, device and user security checks pass.
            cursor.execute("""
                SELECT c.organisation_id, c.device_id,
                       d.public_key
                FROM challenges c
                JOIN sessions s
                  ON s.id = c.session_id
                 AND s.organisation_id = c.organisation_id
                 AND s.device_id = c.device_id
                JOIN devices d
                  ON d.id = c.device_id
                 AND d.organisation_id = c.organisation_id
                JOIN users u
                  ON u.id = s.user_id
                 AND u.organisation_id = s.organisation_id
                WHERE c.session_id = %s
                  AND c.nonce_hash = %s
                  AND c.used_at IS NULL
                  AND c.expires_at > CURRENT_TIMESTAMP
                  AND s.token_hash = %s
                  AND s.status = 'active'
                  AND s.expires_at > CURRENT_TIMESTAMP
                  AND d.status = 'active'
                  AND u.is_active = TRUE
            """, (session_id, nonce_hash, token_hash))

            challenge = cursor.fetchone()

            # Reject missing, expired, used or unauthorised challenges.
            if challenge is None:
                return False

            organisation_id, device_id, public_key = challenge

            # Verify the signature using the device's registered public key.
            if not verify_challenge(public_key, nonce, signature):
                return False

            # Consume the challenge exactly once.
            # The conditions are checked again before updating.
            cursor.execute("""
                UPDATE challenges
                SET used_at = CURRENT_TIMESTAMP
                WHERE organisation_id = %s
                  AND session_id = %s
                  AND device_id = %s
                  AND nonce_hash = %s
                  AND used_at IS NULL
                  AND expires_at > CURRENT_TIMESTAMP
                RETURNING id
            """, (
                organisation_id,
                session_id,
                device_id,
                nonce_hash
            ))

            consumed = cursor.fetchone()

            # Reject the request if another operation already consumed it.
            if consumed is None:
                return False

            # Bind the verified device proof to this active session.
            # The gateway and authenticated API routes require this value.
            cursor.execute("""
                UPDATE sessions
                SET device_verified_at = CURRENT_TIMESTAMP,
                    last_activity = CURRENT_TIMESTAMP
                WHERE id = %s
                  AND organisation_id = %s
                  AND status = 'active'
                  AND expires_at > CURRENT_TIMESTAMP
                RETURNING id
            """, (session_id, organisation_id))

            verified_session = cursor.fetchone()
            return verified_session is not None
