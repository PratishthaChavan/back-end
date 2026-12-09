from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.core.security import hash_password, verify_password
from app.models.user import User
from app.schemas.auth import SignupRequest
from app.schemas.user import ProfileUpdate
from app.services import avatar_service


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email.lower()))
    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: int) -> User | None:
    return await db.get(User, user_id)


async def create_user(db: AsyncSession, data: SignupRequest) -> User:
    user = User(
        email=data.email.lower(),
        full_name=data.full_name.strip(),
        hashed_password=hash_password(data.password),
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def authenticate(db: AsyncSession, email: str, password: str) -> User | None:
    user = await get_user_by_email(db, email)
    if not user or not verify_password(password, user.hashed_password):
        return None
    return user


async def update_profile(db: AsyncSession, user: User, data: ProfileUpdate) -> User:
    user.full_name = data.full_name
    user.phone = data.phone
    user.bio = data.bio
    await db.commit()
    await db.refresh(user)  # reload server-side updated_at
    return user


async def set_avatar(db: AsyncSession, user: User, upload: UploadFile) -> User:
    new_path = await avatar_service.save_avatar(user.id, upload)
    try:
        # Lock the row so concurrent uploads can't both "replace" the same old file.
        await db.refresh(user, with_for_update=True)
        old_path = user.avatar_path
        user.avatar_path = new_path
        await db.commit()
    except Exception:
        await db.rollback()
        avatar_service.delete_avatar_file(new_path)  # don't leave orphaned files
        raise
    # Only delete the previous file once the DB points at the new one.
    await run_in_threadpool(avatar_service.delete_avatar_file, old_path)
    await db.refresh(user)
    return user


async def remove_avatar(db: AsyncSession, user: User) -> User:
    await db.refresh(user, with_for_update=True)
    old_path = user.avatar_path
    if old_path:
        user.avatar_path = None
        await db.commit()
        await run_in_threadpool(avatar_service.delete_avatar_file, old_path)
        await db.refresh(user)
    else:
        await db.commit()  # nothing changed; just release the row lock (keeps attributes loaded)
    return user
