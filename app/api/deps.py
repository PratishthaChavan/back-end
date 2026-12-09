from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.cookies import ACCESS_COOKIE
from app.core.security import TokenError, decode_token
from app.db.session import get_db
from app.models.user import User
from app.services.auth_service import ClientInfo
from app.services.user_service import get_user_by_id


def _unauthorized(message: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=message)


async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)) -> User:
    """Authenticate a request using the access token in its HttpOnly cookie."""
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise _unauthorized("Not authenticated")
    try:
        payload = decode_token(token, "access")
    except TokenError as exc:
        raise _unauthorized(str(exc))

    user = await get_user_by_id(db, int(payload["sub"]))
    if user is None or not user.is_active:
        raise _unauthorized("Not authenticated")
    return user


def get_client_info(request: Request) -> ClientInfo:
    return ClientInfo(
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
