from cryptography.fernet import Fernet, InvalidToken  # type: ignore[reportMissingImports]

from mfa.config import get_encryption_key


def encrypt_secret(secret: str) -> str:
    if not secret:
        raise ValueError("Secret cannot be empty")

    cipher = Fernet(get_encryption_key())

    return cipher.encrypt(
        secret.encode("utf-8")
    ).decode("ascii")


def decrypt_secret(encrypted_secret: str) -> str:
    cipher = Fernet(get_encryption_key())

    try:
        decrypted = cipher.decrypt(
            encrypted_secret.encode("ascii")
        )

        return decrypted.decode("utf-8")

    except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            "Unable to decrypt MFA secret"
        ) from exc