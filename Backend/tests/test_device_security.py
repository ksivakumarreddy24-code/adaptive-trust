
from security import (
    generate_device_keys,
    sign_challenge,
    verify_challenge,
)


def test_valid_device_signature_is_accepted() -> None:
    keys = generate_device_keys()
    nonce = "test-challenge-123"

    signature = sign_challenge(
        keys["private_key"],
        nonce,
    )

    result = verify_challenge(
        keys["public_key"],
        nonce,
        signature,
    )

    assert result is True


def test_signature_for_wrong_challenge_is_rejected() -> None:
    keys = generate_device_keys()
    nonce = "test-challenge-123"

    signature = sign_challenge(
        keys["private_key"],
        nonce,
    )

    result = verify_challenge(
        keys["public_key"],
        "different-challenge",
        signature,
    )

    assert result is False
