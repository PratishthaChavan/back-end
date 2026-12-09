import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

import bcrypt
import jwt

from app.core.config import settings

TokenType = Literal["access", "refresh"]


# ---------- Passwords ----------

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


# ---------- JWT ----------

class TokenError(Exception):
    """Raised for any invalid, expired or wrong-type token. Message is safe to show."""


@dataclass(frozen=True)
class IssuedToken:
    token: str
    jti: str
    expires_at: datetime


def _create_token(user_id: int, token_type: TokenType, lifetime: timedelta, extra: dict | None = None) -> IssuedToken:
    now = datetime.now(timezone.utc)
    expires_at = now + lifetime
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user_id),
        "type": token_type,
        "iat": now,
        "exp": expires_at,
        "jti": jti,
        **(extra or {}),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return IssuedToken(token=token, jti=jti, expires_at=expires_at)


def create_access_token(user_id: int, family_id: str | None = None) -> IssuedToken:
    # "fid" identifies the login session the access token belongs to (e.g. "this device" in activity).
    extra = {"fid": family_id} if family_id else None
    return _create_token(user_id, "access", timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES), extra)


def create_refresh_token(user_id: int, family_id: str) -> IssuedToken:
    # "fid" links every rotated refresh token of one login session (used for reuse detection).
    return _create_token(
        user_id, "refresh", timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS), {"fid": family_id}
    )


def decode_token(token: str, expected_type: TokenType, verify_exp: bool = True) -> dict:
    """Validate signature, expiry, required claims and token type; return the payload."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["sub", "type", "iat", "exp", "jti"], "verify_exp": verify_exp},
        )
    except jwt.ExpiredSignatureError:
        raise TokenError("Token has expired")
    except jwt.PyJWTError:
        raise TokenError("Invalid token")

    if payload.get("type") != expected_type:
        raise TokenError("Invalid token type")
    if not str(payload["sub"]).isdigit():
        raise TokenError("Invalid token")
    return payload


def hash_token(token: str) -> str:
    """SHA-256 of a refresh token. Tokens are high-entropy, so a fast hash is appropriate."""
    return hashlib.sha256(token.encode()).hexdigest()
