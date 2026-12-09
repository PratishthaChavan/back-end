from pathlib import Path
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]  # back-end/


class Settings(BaseSettings):
    """App settings, loaded from environment variables / .env file."""

    DATABASE_URL: str

    # JWT
    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    # A just-rotated refresh token reused within this window (two tabs refreshing at once, or a
    # page reload that dropped the refresh response) is accepted once more instead of
    # triggering reuse detection, as long as its session family is still active.
    REFRESH_REUSE_GRACE_SECONDS: int = 10

    # Cookies. Secure defaults: override COOKIE_SECURE=false only for local HTTP dev.
    COOKIE_SECURE: bool = True
    # "lax"  -> frontend and API on the same site (e.g. app.example.com + api.example.com, or localhost)
    # "none" -> frontend and API on different sites (requires COOKIE_SECURE=true / HTTPS)
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    COOKIE_DOMAIN: str | None = None  # e.g. ".example.com" to share across subdomains

    # Uploads. Relative paths are resolved from the back-end folder.
    UPLOAD_DIR: str = "uploads"
    MAX_AVATAR_SIZE_MB: int = 5

    # Comma-separated list of allowed frontend origins (never "*" with credentials)
    CORS_ORIGINS: str = "http://localhost:5173"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def _check(self):
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            raise ValueError("COOKIE_SAMESITE=none requires COOKIE_SECURE=true")
        if "*" in self.cors_origins_list:
            raise ValueError("CORS_ORIGINS cannot contain '*' when credentials are enabled")
        if len(self.JWT_SECRET_KEY) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters")
        return self

    @property
    def upload_path(self) -> Path:
        path = Path(self.UPLOAD_DIR)
        return path if path.is_absolute() else BASE_DIR / path

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
