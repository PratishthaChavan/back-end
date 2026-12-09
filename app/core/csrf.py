"""CSRF protection for cookie-authenticated requests (double-submit cookie pattern).

A state-changing request (POST/PUT/PATCH/DELETE) that carries an auth cookie must send an
X-CSRF-Token header equal to the csrf_token cookie. A cross-site attacker can make the browser
send cookies, but cannot read the CSRF token (cookie or response header) to forge the header.
"""
import secrets

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.cookies import ACCESS_COOKIE, CSRF_COOKIE, CSRF_HEADER, REFRESH_COOKIE

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
# Login/signup establish a new session and don't rely on existing cookies.
EXEMPT_PATHS = {"/auth/login", "/auth/signup"}


class CSRFMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cookies = request.cookies
        has_auth_cookie = ACCESS_COOKIE in cookies or REFRESH_COOKIE in cookies

        if (
            request.method not in SAFE_METHODS
            and request.url.path not in EXEMPT_PATHS
            and has_auth_cookie
        ):
            cookie_token = cookies.get(CSRF_COOKIE)
            header_token = request.headers.get(CSRF_HEADER)
            if not cookie_token or not header_token or not secrets.compare_digest(cookie_token, header_token):
                return JSONResponse(
                    status_code=403,
                    content={"success": False, "message": "CSRF token missing or invalid", "data": None},
                )

        response = await call_next(request)

        # Echo the current CSRF token so the frontend can (re)load it after a page reload.
        if CSRF_HEADER not in response.headers and CSRF_COOKIE in cookies:
            response.headers[CSRF_HEADER] = cookies[CSRF_COOKIE]
        return response
