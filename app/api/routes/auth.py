from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_info, get_current_user
from app.core.cookies import CSRF_COOKIE, REFRESH_COOKIE, clear_auth_cookies, set_auth_cookies
from app.core.exceptions import AppError, error_response
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import LoginRequest, SignupRequest, UserData, UserOut
from app.schemas.common import ApiResponse
from app.services import auth_service
from app.services.auth_service import ClientInfo

router = APIRouter(prefix="/auth", tags=["auth"])


def _user_data(user: User) -> UserData:
    return UserData(user=UserOut.model_validate(user))


@router.post("/signup", response_model=ApiResponse[UserData], status_code=status.HTTP_201_CREATED)
async def signup(
    data: SignupRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    client: ClientInfo = Depends(get_client_info),
):
    user, tokens = await auth_service.signup(db, data, client)
    set_auth_cookies(response, tokens.access_token, tokens.refresh_token)
    return ApiResponse(message="Signup successful", data=_user_data(user))


@router.post("/login", response_model=ApiResponse[UserData])
async def login(
    data: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    client: ClientInfo = Depends(get_client_info),
):
    user, tokens = await auth_service.login(db, data, client)
    set_auth_cookies(response, tokens.access_token, tokens.refresh_token)
    return ApiResponse(message="Login successful", data=_user_data(user))


@router.post("/refresh", response_model=ApiResponse[UserData])
async def refresh(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    client: ClientInfo = Depends(get_client_info),
):
    try:
        user, tokens = await auth_service.refresh(db, request.cookies.get(REFRESH_COOKIE), client)
    except AppError as exc:
        # The session is unusable: wipe the cookies so the browser stops sending them.
        error = error_response(exc.status_code, exc.message)
        clear_auth_cookies(error)
        return error
    # CSRF middleware already verified this cookie matches the request header.
    set_auth_cookies(response, tokens.access_token, tokens.refresh_token, request.cookies.get(CSRF_COOKIE))
    return ApiResponse(message="Token refreshed", data=_user_data(user))


@router.post("/logout", response_model=ApiResponse[None])
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    await auth_service.logout(db, request.cookies.get(REFRESH_COOKIE))
    clear_auth_cookies(response)
    return ApiResponse(message="Logged out")


@router.get("/me", response_model=ApiResponse[UserData])
async def me(current_user: User = Depends(get_current_user)):
    return ApiResponse(message="Current user", data=_user_data(current_user))
