import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, computed_field, field_validator, model_validator

PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-().]{5,18}[0-9]$")


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    full_name: str
    phone: str | None = None
    bio: str | None = None
    avatar_path: str | None = Field(default=None, exclude=True)
    is_active: bool
    created_at: datetime
    updated_at: datetime | None = None

    @computed_field
    @property
    def avatar_url(self) -> str | None:
        """Public URL path of the avatar, served by the /uploads static mount."""
        return f"/uploads/{self.avatar_path}" if self.avatar_path else None


class UserData(BaseModel):
    user: UserOut


def _blank_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


class ProfileUpdate(BaseModel):
    # Email is deliberately not editable here (no verified email-change flow exists).
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=1, max_length=100)
    phone: str | None = Field(default=None, max_length=20)
    bio: str | None = Field(default=None, max_length=500)

    @field_validator("full_name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = " ".join(v.split())
        if not v:
            raise ValueError("Full name cannot be empty")
        return v

    @field_validator("phone")
    @classmethod
    def _phone(cls, v: str | None) -> str | None:
        v = _blank_to_none(v)
        if v is not None and not PHONE_RE.match(v):
            raise ValueError("Enter a valid phone number (digits, spaces, +, -, parentheses)")
        return v

    @field_validator("bio")
    @classmethod
    def _bio(cls, v: str | None) -> str | None:
        return _blank_to_none(v)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=72)
    new_password: str = Field(min_length=8, max_length=72)

    @model_validator(mode="after")
    def _different(self):
        if self.current_password == self.new_password:
            raise ValueError("New password must be different from the current password")
        return self


class SignInActivity(BaseModel):
    signed_in_at: datetime
    last_active_at: datetime
    user_agent: str | None
    ip_address: str | None
    active: bool
    current: bool


class ActivityData(BaseModel):
    sign_ins: list[SignInActivity]
