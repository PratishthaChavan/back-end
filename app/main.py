from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.routes import auth, users
from app.core.config import settings
from app.core.cookies import CSRF_HEADER
from app.core.csrf import CSRFMiddleware
from app.core.exceptions import error_response, register_exception_handlers
from app.services.avatar_service import avatars_dir

app = FastAPI(title="RTK API")

register_exception_handlers(app)

UPLOAD_ROUTES = {"/users/me/avatar"}
# Multipart overhead allowance on top of the image size limit.
MAX_UPLOAD_REQUEST_BYTES = settings.MAX_AVATAR_SIZE_MB * 1024 * 1024 + 64 * 1024


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Reject oversized uploads before the multipart body is parsed (when Content-Length is sent).
    # The avatar service still enforces the limit while reading, for chunked requests.
    if request.method == "POST" and request.url.path in UPLOAD_ROUTES:
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_UPLOAD_REQUEST_BYTES:
            return error_response(413, f"Image is too large (max {settings.MAX_AVATAR_SIZE_MB} MB)")

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    if request.url.path.startswith("/uploads/"):
        # User-uploaded files are only ever displayed as images, never executed as documents.
        response.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'; sandbox"
        response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    return response


# Middleware order: the last one added runs first. CORS must be outermost so that
# CSRF/size rejections still carry CORS headers and are readable by the frontend.
app.add_middleware(CSRFMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,  # required for cookies
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", CSRF_HEADER],
    expose_headers=[CSRF_HEADER],  # lets the frontend read the CSRF token from responses
)

app.include_router(auth.router)
app.include_router(users.router)

# Public avatar files (random, unguessable names). Directory is created on startup.
avatars_dir()
app.mount("/uploads", StaticFiles(directory=settings.upload_path), name="uploads")


@app.get("/health", tags=["health"])
async def health():
    return {"status": "ok"}
