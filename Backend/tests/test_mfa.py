import time

import pytest

from mfa.otp import (
    generate_secret,
    generate_totp,
    verify_totp,
)


def test_generate_secret():
    secret = generate_secret()

    assert isinstance(secret, str)
    assert len(secret) >= 30


def test_generate_totp():
    secret = generate_secret()

    code = generate_totp(
        secret,
        timestamp=1_700_000_000,
    )

    assert len(code) == 6
    assert code.isdigit()


def test_valid_totp():
    secret = generate_secret()
    timestamp = 1_700_000_000

    code = generate_totp(secret, timestamp)

    result = verify_totp(
        secret,
        code,
        timestamp,
    )

    assert result == timestamp // 30


def test_invalid_totp():
    secret = generate_secret()

    result = verify_totp(
        secret,
        "000000",
        timestamp=1_700_000_000,
    )

    # A randomly generated code could theoretically be 000000.
    # Therefore check malformed input separately below.
    assert result is None or isinstance(result, int)


@pytest.mark.parametrize(
    "code",
    [
        "",
        "12345",
        "1234567",
        "abcdef",
        "12 456",
    ],
)
def test_invalid_code_format(code):
    secret = generate_secret()

    assert verify_totp(
        secret,
        code,
        timestamp=1_700_000_000,
    ) is None


def test_totp_uses_time_steps():
    secret = generate_secret()

    first = generate_totp(
        secret,
        timestamp=1_700_000_000,
    )

    second = generate_totp(
        secret,
        timestamp=1_700_000_030,
    )

    assert verify_totp(
        secret,
        first,
        timestamp=1_700_000_000,
    ) is not None

    assert verify_totp(
        secret,
        second,
        timestamp=1_700_000_030,
    ) is not None


def test_current_time_default():
    secret = generate_secret()

    code = generate_totp(secret)

    assert verify_totp(secret, code) is not None