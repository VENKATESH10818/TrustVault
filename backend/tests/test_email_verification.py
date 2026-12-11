from datetime import datetime, timedelta, timezone

import httpx
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import EmailDeliveryError
from app.core.security import hash_session_token
from app.models.user import User
from app.services.email_service import RESEND_EMAILS_URL, ResendEmailSender

PASSWORD = "StrongPassword123!"


def _resend_settings() -> Settings:
    return Settings(
        DATABASE_URL="sqlite:///trustvault_test.db",
        MIGRATION_DATABASE_URL=None,
        TEST_DATABASE_URL=None,
        TEST_MIGRATION_DATABASE_URL=None,
        AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
        RESEND_API_KEY="re_test_secret",
        EMAIL_FROM_ADDRESS="verify@example.com",
        PUBLIC_APP_URL="https://trustvault.example",
    )


def test_email_configuration_error_lists_missing_setting_names_only() -> None:
    config = Settings(
        DATABASE_URL="sqlite:///trustvault_test.db",
        MIGRATION_DATABASE_URL=None,
        TEST_DATABASE_URL=None,
        TEST_MIGRATION_DATABASE_URL=None,
        AUDIT_HMAC_SECRET="test-audit-secret-is-long-enough-123456",
        RESEND_API_KEY=None,
        EMAIL_FROM_ADDRESS=None,
        PUBLIC_APP_URL="https://trustvault.example",
    )

    with pytest.raises(EmailDeliveryError) as error:
        ResendEmailSender(config).ensure_configured()

    assert "RESEND_API_KEY" in error.value.message
    assert "EMAIL_FROM_ADDRESS" in error.value.message
    assert "test-audit-secret" not in error.value.message


def test_resend_sender_posts_verification_email_over_https(monkeypatch) -> None:
    config = _resend_settings()
    request_data = {}

    def fake_post(url, *, headers, json, timeout):
        request_data.update(
            url=url,
            headers=headers,
            json=json,
            timeout=timeout,
        )
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"id": "email-id"},
        )

    monkeypatch.setattr("app.services.email_service.httpx.post", fake_post)
    ResendEmailSender(config).send_verification_email(
        "recipient@example.com",
        "single-use-token",
    )

    assert request_data["url"] == RESEND_EMAILS_URL
    assert request_data["headers"] == {"Authorization": "Bearer re_test_secret"}
    assert request_data["json"]["from"] == "verify@example.com"
    assert request_data["json"]["to"] == ["recipient@example.com"]
    assert "https://trustvault.example/#verify_email=single-use-token" in request_data["json"]["text"]
    assert request_data["timeout"] == 10.0
    assert "re_test_secret" not in str(config.RESEND_API_KEY)


def test_resend_failure_logs_status_without_response_body_or_credentials(
    monkeypatch,
    caplog,
) -> None:
    config = _resend_settings()

    def fake_post(url, **kwargs):
        return httpx.Response(
            403,
            request=httpx.Request("POST", url),
            json={"message": "re_test_secret recipient@example.com"},
        )

    monkeypatch.setattr("app.services.email_service.httpx.post", fake_post)
    with pytest.raises(EmailDeliveryError) as error:
        ResendEmailSender(config).send_verification_email(
            "recipient@example.com",
            "single-use-token",
        )

    assert "could not send" in error.value.message.lower()
    assert "403" in caplog.text
    assert "re_test_secret" not in caplog.text
    assert "recipient@example.com" not in caplog.text


def _register_pending(client: TestClient, email: str) -> tuple[dict, str]:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Verification User", "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json(), client.app.state.test_email_sender.latest_token


def test_email_must_be_verified_before_login_and_token_is_single_use(
    client: TestClient,
    db_session: Session,
) -> None:
    user_response, token = _register_pending(client, "verify@example.com")
    user = db_session.scalar(select(User).where(User.email == user_response["email"]))
    assert user is not None
    assert user.email_verified_at is None
    assert user.email_verification_token_hash == hash_session_token(token)

    blocked_login = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": PASSWORD},
    )
    assert blocked_login.status_code == 401
    assert "verify your email" in blocked_login.json()["detail"].lower()

    verified = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert verified.status_code == 200
    assert client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 401

    db_session.refresh(user)
    assert user.email_verified_at is not None
    assert user.email_verification_token_hash is None
    assert user.email_verification_expires_at is None

    login = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": PASSWORD},
    )
    assert login.status_code == 200


def test_expired_email_verification_token_is_rejected(
    client: TestClient,
    db_session: Session,
) -> None:
    user_response, token = _register_pending(client, "expired@example.com")
    user = db_session.scalar(select(User).where(User.email == user_response["email"]))
    assert user is not None
    user.email_verification_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()

    response = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert response.status_code == 401


def test_resend_rotates_verification_token_without_disclosing_account_existence(
    client: TestClient,
) -> None:
    _, old_token = _register_pending(client, "resend@example.com")
    response = client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "resend@example.com"},
    )
    assert response.status_code == 202
    assert "if an unverified account exists" in response.json()["message"].lower()
    new_token = client.app.state.test_email_sender.latest_token
    assert new_token != old_token

    invalid_old_token = client.post(
        "/api/v1/auth/verify-email",
        json={"token": old_token},
    )
    assert invalid_old_token.status_code == 401

    unknown_account = client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "unknown@example.com"},
    )
    assert unknown_account.status_code == 202
    assert unknown_account.json() == response.json()

    verified = client.post("/api/v1/auth/verify-email", json={"token": new_token})
    assert verified.status_code == 200


def test_unverified_accounts_are_not_share_recipients(client: TestClient) -> None:
    _register_pending(client, "pending@example.com")
    owner_response, owner_token = _register_pending(client, "owner@example.com")
    assert client.post("/api/v1/auth/verify-email", json={"token": owner_token}).status_code == 200
    owner_login = client.post(
        "/api/v1/auth/login",
        json={"email": owner_response["email"], "password": PASSWORD},
    )
    assert owner_login.status_code == 200

    pending_search = client.get("/api/v1/users/search?q=pending")
    assert pending_search.status_code == 200
    assert pending_search.json() == []

    csrf_token = owner_login.json()["csrf_token"]
    upload = client.post(
        "/api/v1/documents",
        data={"title": "Private"},
        files={"file": ("private.txt", b"private", "text/plain")},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert upload.status_code == 201
    share = client.post(
        f"/api/v1/documents/{upload.json()['id']}/shares",
        json={"recipient_email": "pending@example.com", "permission": "view"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert share.status_code == 404
