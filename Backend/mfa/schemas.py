from pydantic import BaseModel, Field


class MFAEnableRequest(BaseModel):
    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$",
    )


class MFAVerifyRequest(BaseModel):
    challenge_id: str = Field(
        min_length=36,
        max_length=36,
    )

    challenge_token: str = Field(
        min_length=20,
        max_length=128,
    )

    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$",
    )