
from uuid import UUID
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

password_hasher = PasswordHasher()

# Check the email, password and organisation status before creating a login session.
def authenticate_user(
    connection: Any,
    organisation_id: UUID,
    email: str,
    password: str,
) -> dict | None:
    """
    Verify a user's email and password.

    Returns user details when authentication succeeds.
    Returns None when credentials are invalid.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                u.id,
                u.organisation_id,
                u.full_name,
                u.email,
                u.password_hash,
                u.role,
                u.is_active
            FROM users u
            JOIN organisations o ON o.id = u.organisation_id
            WHERE u.organisation_id = %s
              AND LOWER(u.email) = LOWER(%s)
              AND o.is_active = TRUE
            """,
            (organisation_id, email),
        )

        user = cursor.fetchone()

    if user is None:
        return None

    (
        user_id,
        user_organisation_id,
        full_name,
        user_email,
        password_hash,
        role,
        is_active,
    ) = user

    if not is_active or not password_hash:
        return None

    try:
        password_valid = password_hasher.verify(
            password_hash,
            password,
        )
    except (VerificationError, InvalidHashError, TypeError):
        return None

    if not password_valid:
        return None

    return {
        "user_id": user_id,
        "organisation_id": user_organisation_id,
        "full_name": full_name,
        "email": user_email,
        "role": role,
    }