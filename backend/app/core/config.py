from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "TrustVault"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"

    SECRET_KEY: str = Field(
        default="dev-only-insecure-change-me-in-production-min-32-chars",
        min_length=32,
    )
    SESSION_COOKIE_NAME: str = "trustvault_session"
    CSRF_COOKIE_NAME: str = "trustvault_csrf"
    SESSION_TTL_MINUTES: int = 480
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60

    DATABASE_URL: str = "postgresql+psycopg://trustvault_user:CHANGE_ME@localhost:5432/trustvault"
    TEST_DATABASE_URL: str = "postgresql+psycopg://trustvault_user:CHANGE_ME@localhost:5432/trustvault_test"

    STORAGE_BACKEND: Literal["local"] = "local"
    LOCAL_STORAGE_ROOT: Path = Path("./private_storage")
    MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MiB

    CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://localhost:3000"]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
