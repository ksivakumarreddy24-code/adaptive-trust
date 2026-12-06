
import base64
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PublicKey) #pyright:ignore


class DeviceRegistration(BaseModel):

    organisation_id: UUID
    user_id: UUID

    device_name: str = Field(
        min_length=2,
        max_length=150
    )

    device_type: str

    public_key: str

    @field_validator("device_type")
    @classmethod
    def validate_device_type(cls, value):
        if value not in ["browser", "android"]:
            raise ValueError(
                "Device type must be browser or android"
            )
        return value

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value):
        try:
            key_bytes = base64.b64decode(
                value,
                validate=True
            )

            Ed25519PublicKey.from_public_bytes(key_bytes)

            return value

        except Exception:
            raise ValueError("Invalid Ed25519 public key")





class SessionCreate(BaseModel):
    organisation_id: UUID
    user_id: UUID
    device_id: UUID


class ChallengeVerification(BaseModel):
    nonce: str = Field(min_length=10)
    signature: str = Field(min_length=10)


from typing import Literal

class GatewayEvaluation(BaseModel):
    organisation_id: UUID
    session_id: UUID
    signals: dict[str, bool] = Field(default_factory=dict)

class DashboardRequest(BaseModel):
    organisation_id: UUID


class LoginRequest(BaseModel):
    organisation_id: UUID
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    device_id: UUID

