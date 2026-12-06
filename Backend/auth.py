
from uuid import UUID
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

password_hasher = PasswordHasher()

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
                id,
                organisation_id,
                full_name,
                email,
                password_hash,
                role,
                is_active
            FROM users
            WHERE organisation_id = %s
              AND LOWER(email) = LOWER(%s)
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