"""Cookie helpers: the only place that knows cookie names, paths and flags."""
import secrets

from fastapi import Response

from app.core.config import settings

ACCESS_COOKIE = "access_token"
REFRESH_COOKIE = "refresh_token"
CSRF_COOKIE = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"

# Refresh token is only sent to /auth/* (refresh + logout), never to regular API routes.
REFRESH_COOKIE_PATH = "/auth"


def _common() -> dict:
    return {
        "secure": settings.COOKIE_SECURE,
        "samesite": settings.COOKIE_SAMESITE,
        "domain": settings.COOKIE_DOMAIN,
    }


def set_auth_cookies(
    response: Response, access_token: str, refresh_token: str, csrf_token: str | None = None
) -> str:
    """Set access, refresh and CSRF cookies. Returns the CSRF token.

    Pass the existing csrf_token on refresh to keep it stable for the whole login session, so
    requests already in flight with the current X-CSRF-Token header don't fail.
    """
    access_age = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    refresh_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60

    response.set_cookie(ACCESS_COOKIE, access_token, max_age=access_age, httponly=True, path="/", **_common())
    response.set_cookie(
        REFRESH_COOKIE, refresh_token, max_age=refresh_age, httponly=True, path=REFRESH_COOKIE_PATH, **_common()
    )
    # CSRF token is intentionally NOT HttpOnly (double-submit pattern). It is also echoed in the
    # X-CSRF-Token response header so a frontend on a different domain can read it.
    csrf_token = csrf_token or secrets.token_urlsafe(32)
    response.set_cookie(CSRF_COOKIE, csrf_token, max_age=refresh_age, httponly=False, path="/", **_common())
    response.headers[CSRF_HEADER] = csrf_token
    return csrf_token


def clear_auth_cookies(response: Response) -> None:
    common = _common()
    response.delete_cookie(ACCESS_COOKIE, path="/", httponly=True, **common)
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, httponly=True, **common)
    response.delete_cookie(CSRF_COOKIE, path="/", **common)
