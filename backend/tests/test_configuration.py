import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_production_settings_reject_insecure_session_cookies() -> None:
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
        )

    settings = Settings(
        ENVIRONMENT="production",
        SECRET_KEY="a-production-secret-that-is-long-enough-123456",
        COOKIE_SECURE=True,
    )
    assert settings.COOKIE_SECURE

    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="CHANGE_ME_to_a_production_secret_123456",
            COOKIE_SECURE=True,
        )

    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
            COOKIE_SECURE=True,
            CORS_ORIGINS=["*"],
        )


def test_samesite_none_requires_secure_cookie() -> None:
    with pytest.raises(ValidationError):
        Settings(COOKIE_SAMESITE="none", COOKIE_SECURE=False)


def test_development_and_test_database_targets_must_differ() -> None:
    database_url = "postgresql+psycopg://user:password@localhost:5432/trustvault"
    with pytest.raises(ValidationError):
        Settings(DATABASE_URL=database_url, TEST_DATABASE_URL=database_url)
