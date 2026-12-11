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


def test_neon_pooled_runtime_and_direct_migration_urls_are_compatible() -> None:
    settings = Settings(
        DATABASE_URL=(
            "postgresql+psycopg://app:password@"
            "ep-example-pooler.c-5.ap-southeast-1.aws.neon.tech/neondb"
        ),
        MIGRATION_DATABASE_URL=(
            "postgresql+psycopg://migrator:password@"
            "ep-example.c-5.ap-southeast-1.aws.neon.tech/neondb"
        ),
        TEST_DATABASE_URL="postgresql+psycopg://test:password@localhost:5432/trustvault_test",
        TEST_MIGRATION_DATABASE_URL=(
            "postgresql+psycopg://migrator:password@localhost:5432/trustvault_test"
        ),
        AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
    )
    assert settings.MIGRATION_DATABASE_URL is not None

    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL=(
                "postgresql+psycopg://app:password@"
                "ep-example-pooler.c-5.ap-southeast-1.aws.neon.tech/neondb"
            ),
            MIGRATION_DATABASE_URL=(
                "postgresql+psycopg://migrator:password@"
                "ep-different.c-5.ap-southeast-1.aws.neon.tech/neondb"
            ),
            TEST_DATABASE_URL="postgresql+psycopg://test:password@localhost:5432/trustvault_test",
            TEST_MIGRATION_DATABASE_URL=(
                "postgresql+psycopg://migrator:password@localhost:5432/trustvault_test"
            ),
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


def test_smtp_credentials_must_be_configured_together() -> None:
    with pytest.raises(ValidationError):
        Settings(
            SMTP_USERNAME="mailer@example.com",
            SMTP_PASSWORD=None,
            AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
        )


def test_production_email_verification_url_requires_https() -> None:
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a-production-secret-that-is-long-enough-123456",
            AUDIT_HMAC_SECRET="a-production-audit-secret-long-enough-123456",
            COOKIE_SECURE=True,
            CORS_ORIGINS=["https://trustvault.example"],
            ALLOWED_HOSTS=["trustvault.example"],
            PUBLIC_APP_URL="http://trustvault.example",
        )
