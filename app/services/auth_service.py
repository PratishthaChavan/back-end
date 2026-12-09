"""Authentication use cases: signup, login, refresh-token rotation, logout."""
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import status
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError
from app.core.security import (
    TokenError,
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_token,
)
from app.models.refresh_session import RefreshSession
from app.models.user import User
from app.schemas.auth import LoginRequest, SignupRequest
from app.schemas.user import ChangePasswordRequest, SignInActivity
from app.services import user_service

logger = logging.getLogger(__name__)

SESSION_EXPIRED = "Session expired, please log in again"


@dataclass(frozen=True)
class ClientInfo:
    user_agent: str | None = None
    ip_address: str | None = None


@dataclass(frozen=True)
class AuthTokens:
    access_token: str
    refresh_token: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _unauthorized(message: str) -> AppError:
    return AppError(message, status.HTTP_401_UNAUTHORIZED)


async def _issue_tokens(
    db: AsyncSession, user: User, client: ClientInfo, family_id: str | None = None
) -> tuple[AuthTokens, str]:
    """Create an access token + a refresh token and persist the refresh session (no commit)."""
    family_id = family_id or uuid.uuid4().hex
    access = create_access_token(user.id, family_id)
    refresh = create_refresh_token(user.id, family_id)
    db.add(
        RefreshSession(
            user_id=user.id,
            family_id=family_id,
            jti=refresh.jti,
            token_hash=hash_token(refresh.token),
            expires_at=refresh.expires_at,
            user_agent=(client.user_agent or "")[:255] or None,
            ip_address=client.ip_address,
        )
    )
    return AuthTokens(access.token, refresh.token), refresh.jti


async def _revoke_family(db: AsyncSession, family_id: str) -> None:
    await db.execute(
        update(RefreshSession)
        .where(RefreshSession.family_id == family_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=_now())
    )


async def _within_reuse_grace(db: AsyncSession, session: RefreshSession) -> bool:
    """True if this revoked token was *rotated* (not logged out) within the grace window and its
    family still has an active session (i.e. no logout / reuse-detection happened since)."""
    grace = timedelta(seconds=settings.REFRESH_REUSE_GRACE_SECONDS)
    if not session.replaced_by_jti or _now() - session.revoked_at > grace:
        return False
    active = await db.scalar(
        select(func.count())
        .select_from(RefreshSession)
        .where(
            RefreshSession.family_id == session.family_id,
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > _now(),
        )
    )
    return bool(active)


async def _active_user_or_revoke(db: AsyncSession, session: RefreshSession) -> User:
    user = await user_service.get_user_by_id(db, session.user_id)
    if user is None or not user.is_active:
        await _revoke_family(db, session.family_id)
        await db.commit()
        raise _unauthorized(SESSION_EXPIRED)
    return user


async def signup(db: AsyncSession, data: SignupRequest, client: ClientInfo) -> tuple[User, AuthTokens]:
    if await user_service.get_user_by_email(db, data.email):
        raise AppError("Email is already registered", status.HTTP_409_CONFLICT)
    try:
        user = await user_service.create_user(db, data)
    except IntegrityError:  # race: same email inserted concurrently
        await db.rollback()
        raise AppError("Email is already registered", status.HTTP_409_CONFLICT)

    # (If email verification is added later, skip issuing tokens here until verified.)
    tokens, _ = await _issue_tokens(db, user, client)
    await db.commit()
    return user, tokens


async def login(db: AsyncSession, data: LoginRequest, client: ClientInfo) -> tuple[User, AuthTokens]:
    user = await user_service.authenticate(db, data.email, data.password)
    if not user:
        raise _unauthorized("Incorrect email or password")
    if not user.is_active:
        raise AppError("Account is disabled", status.HTTP_403_FORBIDDEN)

    tokens, _ = await _issue_tokens(db, user, client)
    await db.commit()
    return user, tokens


async def refresh(db: AsyncSession, raw_token: str | None, client: ClientInfo) -> tuple[User, AuthTokens]:
    """Validate a refresh token, rotate it, and return a fresh token pair."""
    if not raw_token:
        raise _unauthorized("Refresh token missing")
    try:
        payload = decode_token(raw_token, "refresh")
    except TokenError:
        raise _unauthorized(SESSION_EXPIRED)

    # Lock the row so two concurrent refreshes with the same token can't both succeed.
    result = await db.execute(
        select(RefreshSession).where(RefreshSession.jti == payload["jti"]).with_for_update()
    )
    session = result.scalar_one_or_none()
    if (
        session is None
        or not secrets.compare_digest(session.token_hash, hash_token(raw_token))
        or session.user_id != int(payload["sub"])
    ):
        raise _unauthorized(SESSION_EXPIRED)

    if session.expires_at <= _now():
        raise _unauthorized(SESSION_EXPIRED)

    if session.revoked_at is not None:
        if await _within_reuse_grace(db, session):
            # Benign race: the token was rotated moments ago but the client never got the new
            # cookies (another tab refreshed at the same time, or the page reloaded and the
            # browser dropped the response). Issue a parallel pair in the same family.
            user = await _active_user_or_revoke(db, session)
            tokens, _ = await _issue_tokens(db, user, client, family_id=session.family_id)
            await db.commit()
            return user, tokens

        # A token that was already rotated (or logged out) is being used again: it may have been
        # stolen. Kill the whole session family so neither the attacker nor the victim can continue.
        await _revoke_family(db, session.family_id)
        await db.commit()
        logger.warning("Refresh token reuse detected (user_id=%s, family=%s)", session.user_id, session.family_id)
        raise _unauthorized(SESSION_EXPIRED)

    user = await _active_user_or_revoke(db, session)

    # Rotate: revoke the old token and issue a new pair in the same family.
    tokens, new_jti = await _issue_tokens(db, user, client, family_id=session.family_id)
    session.revoked_at = _now()
    session.replaced_by_jti = new_jti
    await db.commit()
    return user, tokens


async def logout(db: AsyncSession, raw_token: str | None) -> None:
    """Revoke the session behind a refresh token. Never fails: invalid/expired tokens are ignored."""
    if not raw_token:
        return
    try:
        # Expired tokens are still accepted here so their session row can be revoked.
        payload = decode_token(raw_token, "refresh", verify_exp=False)
    except TokenError:
        return

    session = (
        await db.execute(select(RefreshSession).where(RefreshSession.jti == payload["jti"]))
    ).scalar_one_or_none()
    if session and secrets.compare_digest(session.token_hash, hash_token(raw_token)):
        await _revoke_family(db, session.family_id)
        await db.commit()


async def change_password(
    db: AsyncSession, user: User, data: ChangePasswordRequest, client: ClientInfo
) -> AuthTokens:
    """Change the password, sign out every other session, and issue fresh tokens for this one."""
    if not verify_password(data.current_password, user.hashed_password):
        # 400, not 401: a wrong password must not look like an expired session to the client.
        raise AppError("Current password is incorrect", status.HTTP_400_BAD_REQUEST)

    user.hashed_password = hash_password(data.new_password)
    await db.execute(
        update(RefreshSession)
        .where(RefreshSession.user_id == user.id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=_now())
    )
    tokens, _ = await _issue_tokens(db, user, client)
    await db.commit()
    await db.refresh(user)
    return tokens


def current_family_id(raw_access_token: str | None) -> str | None:
    if not raw_access_token:
        return None
    try:
        return decode_token(raw_access_token, "access").get("fid")
    except TokenError:
        return None


async def recent_sign_ins(
    db: AsyncSession, user_id: int, current_family: str | None, limit: int = 10
) -> list[SignInActivity]:
    """One entry per login (session family), newest first, built from real refresh-session rows."""
    rs = RefreshSession
    rows = await db.execute(
        select(
            rs.family_id,
            func.min(rs.created_at).label("signed_in_at"),
            func.max(rs.created_at).label("last_active_at"),
            func.bool_or(rs.revoked_at.is_(None) & (rs.expires_at > func.now())).label("active"),
            func.array_agg(aggregate_order_by(rs.user_agent, rs.created_at.asc()))[1].label("user_agent"),
            func.array_agg(aggregate_order_by(rs.ip_address, rs.created_at.desc()))[1].label("ip_address"),
        )
        .where(rs.user_id == user_id)
        .group_by(rs.family_id)
        .order_by(func.min(rs.created_at).desc())
        .limit(limit)
    )
    return [
        SignInActivity(
            signed_in_at=r.signed_in_at,
            last_active_at=r.last_active_at,
            user_agent=r.user_agent,
            ip_address=r.ip_address,
            active=bool(r.active),
            current=r.family_id == current_family,
        )
        for r in rows
    ]
