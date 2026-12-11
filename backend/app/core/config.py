from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from pydantic import EmailStr, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = PROJECT_ROOT / ".env" if (PROJECT_ROOT / "backend").is_dir() else None


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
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
    AUDIT_HMAC_SECRET: str = Field(min_length=32)
    SESSION_COOKIE_NAME: str = "trustvault_session"
    CSRF_COOKIE_NAME: str = "trustvault_csrf"
    SESSION_TTL_MINUTES: int = 480
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    REGISTER_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    REGISTER_RATE_LIMIT_WINDOW_SECONDS: int = 60
    TRUST_PROXY_HEADERS: bool = False
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_FROM_ADDRESS: EmailStr | None = None
    SMTP_USE_SSL: bool = False
    PUBLIC_APP_URL: str | None = None

    DATABASE_URL: str = Field(min_length=1)
    MIGRATION_DATABASE_URL: str | None = None
    TEST_DATABASE_URL: str | None = None
    TEST_MIGRATION_DATABASE_URL: str | None = None

    STORAGE_BACKEND: Literal["local", "r2"] = "local"
    LOCAL_STORAGE_ROOT: Path = Path("./private_storage")
    R2_ACCOUNT_ID: str | None = None
    R2_ACCESS_KEY_ID: str | None = None
    R2_SECRET_ACCESS_KEY: str | None = None
    R2_BUCKET_NAME: str | None = None
    R2_ENDPOINT_URL: str | None = None
    MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MiB

    CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://localhost:3000"]
    ALLOWED_HOSTS: list[str] = ["localhost", "127.0.0.1", "testserver"]

    @field_validator(
        "SMTP_HOST",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_FROM_ADDRESS",
        "PUBLIC_APP_URL",
        mode="before",
    )
    @classmethod
    def normalize_empty_email_settings(cls, value):
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        development_target = urlparse(self.DATABASE_URL)
        development_identity = (
            development_target.scheme.split("+", 1)[0],
            (development_target.hostname or "").lower(),
            development_target.port or 5432,
            development_target.path,
        )
        if self.TEST_DATABASE_URL:
            test_target = urlparse(self.TEST_DATABASE_URL)
            test_identity = (
                test_target.scheme.split("+", 1)[0],
                (test_target.hostname or "").lower(),
                test_target.port or 5432,
                test_target.path,
            )
            if development_identity == test_identity:
                raise ValueError("TEST_DATABASE_URL must target a database separate from DATABASE_URL.")
        if self.MIGRATION_DATABASE_URL:
            runtime = urlparse(self.DATABASE_URL)
            migration = urlparse(self.MIGRATION_DATABASE_URL)
            runtime_hostname = (runtime.hostname or "").lower()
            migration_hostname = (migration.hostname or "").lower()
            if runtime_hostname.endswith(".neon.tech") and migration_hostname.endswith(".neon.tech"):
                runtime_hostname = runtime_hostname.replace("-pooler.", ".", 1)
                migration_hostname = migration_hostname.replace("-pooler.", ".", 1)
            if (
                runtime.scheme != migration.scheme
                or runtime_hostname != migration_hostname
                or (runtime.port or 5432) != (migration.port or 5432)
                or runtime.path != migration.path
                or unquote(runtime.username or "") == unquote(migration.username or "")
            ):
                raise ValueError(
                    "MIGRATION_DATABASE_URL must target DATABASE_URL's database using a different role."
                )
        if self.TEST_MIGRATION_DATABASE_URL and self.TEST_DATABASE_URL:
            test_runtime = urlparse(self.TEST_DATABASE_URL)
            test_migration = urlparse(self.TEST_MIGRATION_DATABASE_URL)
            if (
                test_runtime.scheme != test_migration.scheme
                or (test_runtime.hostname or "").lower()
                != (test_migration.hostname or "").lower()
                or (test_runtime.port or 5432) != (test_migration.port or 5432)
                or test_runtime.path != test_migration.path
                or unquote(test_runtime.username or "") == unquote(test_migration.username or "")
            ):
                raise ValueError(
                    "TEST_MIGRATION_DATABASE_URL must target TEST_DATABASE_URL's database using a different role."
                )
        elif self.TEST_MIGRATION_DATABASE_URL:
            raise ValueError("TEST_DATABASE_URL is required with TEST_MIGRATION_DATABASE_URL.")
        if self.SESSION_TTL_MINUTES < 1:
            raise ValueError("SESSION_TTL_MINUTES must be positive.")
        if self.LOGIN_RATE_LIMIT_MAX_ATTEMPTS < 1 or self.LOGIN_RATE_LIMIT_WINDOW_SECONDS < 1:
            raise ValueError("Login rate-limit values must be positive.")
        if self.REGISTER_RATE_LIMIT_MAX_ATTEMPTS < 1 or self.REGISTER_RATE_LIMIT_WINDOW_SECONDS < 1:
            raise ValueError("Registration rate-limit values must be positive.")
        if not 1 <= self.SMTP_PORT <= 65535:
            raise ValueError("SMTP_PORT must be between 1 and 65535.")
        if bool(self.SMTP_USERNAME) != bool(self.SMTP_PASSWORD):
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be configured together.")
        if self.PUBLIC_APP_URL:
            frontend_url = urlparse(self.PUBLIC_APP_URL)
            if (
                frontend_url.scheme not in ("http", "https")
                or not frontend_url.hostname
                or frontend_url.username
                or frontend_url.password
                or frontend_url.query
                or frontend_url.fragment
            ):
                raise ValueError("PUBLIC_APP_URL must be an absolute HTTP(S) URL without credentials, query, or fragment.")
            if self.ENVIRONMENT == "production" and frontend_url.scheme != "https":
                raise ValueError("PUBLIC_APP_URL must use HTTPS in production.")
        if self.MAX_UPLOAD_SIZE_BYTES < 1:
            raise ValueError("MAX_UPLOAD_SIZE_BYTES must be positive.")
        if self.STORAGE_BACKEND == "r2":
            r2_values = (
                self.R2_ACCOUNT_ID,
                self.R2_ACCESS_KEY_ID,
                self.R2_SECRET_ACCESS_KEY,
                self.R2_BUCKET_NAME,
            )
            if any(not value for value in r2_values):
                raise ValueError(
                    "R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, "
                    "and R2_BUCKET_NAME are required when STORAGE_BACKEND=r2."
                )
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            raise ValueError("SameSite=None cookies must be Secure.")
        if self.ENVIRONMENT == "production":
            if self.DEBUG:
                raise ValueError("DEBUG must be disabled in production.")
            if "*" in self.ALLOWED_HOSTS:
                raise ValueError("Wildcard trusted hosts are not allowed in production.")
            if not self.COOKIE_SECURE:
                raise ValueError("COOKIE_SECURE must be enabled in production.")
            if "*" in self.CORS_ORIGINS:
                raise ValueError("Wildcard CORS origins are not allowed in production.")
            normalized_secret = self.SECRET_KEY.lower().replace("_", "-")
            if "change-me" in normalized_secret or normalized_secret.startswith("dev-only-"):
                raise ValueError("SECRET_KEY must be replaced with a unique secret in production.")
            normalized_audit = self.AUDIT_HMAC_SECRET.lower().replace("_", "-")
            if "change-me" in normalized_audit or normalized_audit.startswith("dev-only-"):
                raise ValueError("AUDIT_HMAC_SECRET must be replaced with a unique secret in production.")
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()  # type: ignore[call-arg]
