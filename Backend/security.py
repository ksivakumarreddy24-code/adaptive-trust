
import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature  #pyright:ignore
from cryptography.hazmat.primitives import serialization #pyright:ignore
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,Ed25519PublicKey,) #pyright:ignore

def _decode_base64(value: str, field_name: str) -> bytes:
    """Decode Base64 text strictly."""
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"{field_name} must be a non-empty Base64 string"
        )

    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(
            f"Invalid Base64 value for {field_name}"
        ) from exc

def generate_device_keys() -> dict[str, str]:
    """Generate an Ed25519 public and private key pair."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return {
        "private_key": base64.b64encode(
            private_bytes
        ).decode("ascii"),
        "public_key": base64.b64encode(
            public_bytes
        ).decode("ascii"),
    }

def sign_challenge(private_key_text: str, nonce: str) -> str:
    """Sign a challenge using the device's private key."""
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("Nonce must be a non-empty string")

    private_bytes = _decode_base64(
        private_key_text,
        "private key",
    )

    if len(private_bytes) != 32:
        raise ValueError(
            "Ed25519 private key must be exactly 32 bytes"
        )

    private_key = Ed25519PrivateKey.from_private_bytes(
        private_bytes
    )

    signature = private_key.sign(
        nonce.encode("utf-8")
    )

    return base64.b64encode(
        signature
    ).decode("ascii")

def verify_challenge(
    public_key_text: str,
    nonce: str,
    signature_text: str,
) -> bool:
    """Verify a challenge signature using the public key."""
    if not isinstance(nonce, str) or not nonce:
        return False

    try:
        public_bytes = _decode_base64(
            public_key_text,
            "public key",
        )

        signature = _decode_base64(
            signature_text,
            "signature",
        )

        if len(public_bytes) != 32:
            return False

        if len(signature) != 64:
            return False

        public_key = Ed25519PublicKey.from_public_bytes(
            public_bytes
        )

        public_key.verify(
            signature,
            nonce.encode("utf-8"),
        )

        return True

    except (
        ValueError,
        TypeError,
        binascii.Error,
        InvalidSignature,
    ):
        return False

def hash_nonce(nonce: str) -> str:
    """Create a SHA-256 hash of a challenge nonce."""
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("Nonce must be a non-empty string")

    return hashlib.sha256(
        nonce.encode("utf-8")
    ).hexdigest()