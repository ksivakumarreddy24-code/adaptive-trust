import base64
import hashlib
import hmac
import secrets
import struct
import time

from mfa.config import (
    OTP_DIGITS,
    OTP_PERIOD_SECONDS,
    OTP_VALIDATION_WINDOW,
)


def generate_secret() -> str:
    """Generate a random Base32 authenticator secret."""

    return base64.b32encode(
        secrets.token_bytes(20)
    ).decode("ascii").rstrip("=")


def generate_totp(
    secret: str,
    timestamp: int | None = None,
) -> str:
    """Generate a six-digit TOTP code."""

    if timestamp is None:
        timestamp = int(time.time())

    padded_secret = secret.upper() + (
        "=" * ((8 - len(secret) % 8) % 8)
    )

    key = base64.b32decode(
        padded_secret,
        casefold=True,
    )

    counter = timestamp // OTP_PERIOD_SECONDS

    message = struct.pack(">Q", counter)

    digest = hmac.new(
        key,
        message,
        hashlib.sha1,
    ).digest()

    offset = digest[-1] & 0x0F

    binary_code = struct.unpack(
        ">I",
        digest[offset:offset + 4],
    )[0] & 0x7FFFFFFF

    code = binary_code % (10 ** OTP_DIGITS)

    return str(code).zfill(OTP_DIGITS)


def verify_totp(
    secret: str,
    code: str,
    timestamp: int | None = None,
) -> int | None:
    """
    Verify a TOTP code.

    Returns the matched time step, or None.
    The caller must enforce replay protection by
    checking and updating last_used_step in the DB.
    """

    if (
        not isinstance(code, str)
        or len(code) != OTP_DIGITS
        or not code.isdigit()
    ):
        return None

    if timestamp is None:
        timestamp = int(time.time())

    current_step = timestamp // OTP_PERIOD_SECONDS

    for offset in range(
        -OTP_VALIDATION_WINDOW,
        OTP_VALIDATION_WINDOW + 1,
    ):
        matched_step = current_step + offset

        if matched_step < 0:
            continue

        expected = generate_totp(
            secret,
            matched_step * OTP_PERIOD_SECONDS,
        )

        if hmac.compare_digest(expected, code):
            return matched_step

    return None


def build_otpauth_uri(
    secret: str,
    email: str,
    issuer: str = "AdaptiveTrust",
) -> str:
    """Build the URI that authenticator apps can import."""

    from urllib.parse import quote

    label = quote(f"{issuer}:{email}")
    issuer_value = quote(issuer)

    return (
        f"otpauth://totp/{label}"
        f"?secret={secret}"
        f"&issuer={issuer_value}"
        f"&algorithm=SHA1"
        f"&digits={OTP_DIGITS}"
        f"&period={OTP_PERIOD_SECONDS}"
    )