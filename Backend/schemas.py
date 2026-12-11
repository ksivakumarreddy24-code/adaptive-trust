
import base64
import binascii

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, StrictBool, field_validator

from cryptography.hazmat.primitives.asymmetric.ed25519 import ( Ed25519PublicKey)  # pyright: ignore


class DeviceRegistration(BaseModel):
    organisation_id: UUID
    user_id: UUID

    device_name: str = Field(
        min_length=2,
        max_length=150
    )

    device_type: Literal["browser", "android"]

    public_key: str

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value: str) -> str:
        try:
            key_bytes = base64.b64decode(
                value,
                validate=True
            )

            if len(key_bytes) != 32:
                raise ValueError(
                    "Ed25519 public key must be exactly 32 bytes"
                )

            Ed25519PublicKey.from_public_bytes(key_bytes)

            return value

        except (binascii.Error, ValueError, TypeError) as exc:
            raise ValueError(
                "Invalid Ed25519 public key"
            ) from exc

class BrowserEnrollmentOtpRequest(BaseModel):
    organisation_id: UUID
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()
    
class BrowserDeviceEnrollment(BaseModel):
    organisation_id: UUID

    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)

    device_name: str = Field(min_length=2, max_length=150)
    public_key: str
    email_otp: str = Field(
        pattern=r"^\d{6}$",
    )

    mfa_code: str | None = Field(
        default=None,
        pattern=r"^\d{6}$",
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value: str) -> str:
        try:
            key_bytes = base64.b64decode(value, validate=True)

            if len(key_bytes) != 32:
                raise ValueError("Ed25519 public key must be exactly 32 bytes")

            Ed25519PublicKey.from_public_bytes(key_bytes)
            return value

        except (binascii.Error, ValueError, TypeError) as exc:
            raise ValueError("Invalid Ed25519 public key") from exc
class SessionCreate(BaseModel):
    organisation_id: UUID
    user_id: UUID
    device_id: UUID


class ChallengeVerification(BaseModel):
    nonce: str = Field(
        min_length=10,
        max_length=256
    )

    signature: str = Field(
        min_length=10,
        max_length=256
    )

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        try:
            signature_bytes = base64.b64decode(
                value,
                validate=True
            )

            if len(signature_bytes) != 64:
                raise ValueError(
                    "Ed25519 signature must be exactly 64 bytes"
                )

            return value

        except (binascii.Error, ValueError, TypeError) as exc:
            raise ValueError(
                "Invalid Ed25519 signature"
            ) from exc


class GatewayEvaluation(BaseModel):
    organisation_id: UUID
    session_id: UUID

    signals: dict[str, StrictBool] = Field(
        default_factory=dict
)

class DashboardRequest(BaseModel):
    organisation_id: UUID


class LoginRequest(BaseModel):
    organisation_id: UUID

    email: str = Field(
        min_length=5,
        max_length=255
    )

    password: str = Field(
        min_length=8,
        max_length=128
    )

    device_id: UUID
