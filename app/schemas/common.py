from typing import Generic, TypeVar

from pydantic import BaseModel

T = TypeVar("T")


class ApiResponse(BaseModel, Generic[T]):
    """Envelope used by every endpoint: {"success": bool, "message": str, "data": T | null}."""

    success: bool = True
    message: str
    data: T | None = None
