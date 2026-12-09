"""Profile endpoints. Every route acts on the authenticated user only ("me"), so a user can
never read or modify another user's profile or avatar."""
from fastapi import APIRouter, Depends, File, Request, Response, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_info, get_current_user
from app.core.cookies import ACCESS_COOKIE, CSRF_COOKIE, set_auth_cookies
from app.db.session import get_db
from app.models.user import User
from app.schemas.common import ApiResponse
from app.schemas.user import ActivityData, ChangePasswordRequest, ProfileUpdate, UserData, UserOut
from app.services import auth_service, user_service
from app.services.auth_service import ClientInfo

router = APIRouter(prefix="/users", tags=["users"])


def _user_data(user: User) -> UserData:
    return UserData(user=UserOut.model_validate(user))


@router.get("/me", response_model=ApiResponse[UserData])
async def get_me(user: User = Depends(get_current_user)):
    return ApiResponse(message="Profile loaded", data=_user_data(user))


@router.put("/me", response_model=ApiResponse[UserData])
async def update_me(
    data: ProfileUpdate, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)
):
    user = await user_service.update_profile(db, user, data)
    return ApiResponse(message="Profile updated", data=_user_data(user))


@router.post("/me/avatar", response_model=ApiResponse[UserData])
async def upload_avatar(
    file: UploadFile = File(..., description="JPG, PNG or WebP, max 5 MB"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user = await user_service.set_avatar(db, user, file)
    return ApiResponse(message="Profile photo updated", data=_user_data(user))


@router.delete("/me/avatar", response_model=ApiResponse[UserData])
async def delete_avatar(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user = await user_service.remove_avatar(db, user)
    return ApiResponse(message="Profile photo removed", data=_user_data(user))


@router.put("/me/password", response_model=ApiResponse[None])
async def change_password(
    data: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    client: ClientInfo = Depends(get_client_info),
):
    tokens = await auth_service.change_password(db, user, data, client)
    set_auth_cookies(response, tokens.access_token, tokens.refresh_token, request.cookies.get(CSRF_COOKIE))
    return ApiResponse(message="Password changed. Other devices have been signed out.")


@router.get("/me/activity", response_model=ApiResponse[ActivityData])
async def activity(
    request: Request, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)
):
    current = auth_service.current_family_id(request.cookies.get(ACCESS_COOKIE))
    sign_ins = await auth_service.recent_sign_ins(db, user.id, current)
    return ApiResponse(message="Recent activity", data=ActivityData(sign_ins=sign_ins))
