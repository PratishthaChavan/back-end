from pydantic import BaseModel, EmailStr, Field

from app.schemas.user import UserData, UserOut  # noqa: F401  (re-exported)


class SignupRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=100)
    # bcrypt only uses the first 72 bytes, so cap the length
    password: str = Field(min_length=8, max_length=72)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
