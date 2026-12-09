import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_production_settings_reject_insecure_session_cookies() -> None:
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
            AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
        )

    settings = Settings(
        ENVIRONMENT="production",
        SECRET_KEY="a-production-secret-that-is-long-enough-123456",
        AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
        COOKIE_SECURE=True,
    )
    assert settings.COOKIE_SECURE

    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="CHANGE_ME_to_a_production_secret_123456",
            AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
            COOKIE_SECURE=True,
        )

    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
            AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
            COOKIE_SECURE=True,
            CORS_ORIGINS=["*"],
        )


def test_samesite_none_requires_secure_cookie() -> None:
    with pytest.raises(ValidationError):
        Settings(COOKIE_SAMESITE="none", COOKIE_SECURE=False)


def test_development_and_test_database_targets_must_differ() -> None:
    database_url = "postgresql+psycopg://user:password@localhost:5432/trustvault"
    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL=database_url,
            TEST_DATABASE_URL=database_url,
            AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
        )


def test_audit_hmac_secret_is_required_and_migration_role_is_separate() -> None:
    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL="postgresql+psycopg://app:password@localhost:5432/trustvault",
            TEST_DATABASE_URL="postgresql+psycopg://app:password@localhost:5432/trustvault_test",
            AUDIT_HMAC_SECRET=None,
        )

    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL="postgresql+psycopg://app:password@localhost:5432/trustvault",
            MIGRATION_DATABASE_URL="postgresql+psycopg://app:password@localhost:5432/trustvault",
            TEST_DATABASE_URL="postgresql+psycopg://app:password@localhost:5432/trustvault_test",
            AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
        )


def test_production_settings_reject_wildcard_trusted_hosts() -> None:
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
            AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
            COOKIE_SECURE=True,
            CORS_ORIGINS=["https://trustvault.example"],
            ALLOWED_HOSTS=["*"],
        )
