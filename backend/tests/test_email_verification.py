from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_session_token
from app.models.user import User

PASSWORD = "StrongPassword123!"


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
