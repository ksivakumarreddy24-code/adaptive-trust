import os

OTP_DIGITS = 6
OTP_PERIOD_SECONDS = 30
OTP_VALIDATION_WINDOW = 1

MFA_CHALLENGE_EXPIRY_SECONDS = 300
MFA_MAX_ATTEMPTS = 5


def get_encryption_key() -> bytes:
    key = os.getenv("MFA_ENCRYPTION_KEY")

    if not key:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY is not configured"
        )

    return key.encode("ascii")