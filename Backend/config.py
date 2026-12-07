import os


LOGIN_RATE_LIMIT_WINDOW_SECONDS = 900

LOGIN_ACCOUNT_IP_MAX_ATTEMPTS = 5

LOGIN_IP_MAX_ATTEMPTS = 60


def get_rate_limit_secret() -> bytes:
    """
    Return the secret used to hash rate-limit identifiers.

    Use a dedicated RATE_LIMIT_SECRET where possible.
    DB_PASSWORD is a fallback for local development.
    """
    secret = (
        os.getenv("RATE_LIMIT_SECRET")
        or os.getenv("DB_PASSWORD")
    )

    if not secret:
        raise RuntimeError(
            "RATE_LIMIT_SECRET must be configured"
        )

    return secret.encode("utf-8")