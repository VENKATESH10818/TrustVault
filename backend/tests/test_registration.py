from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import User

PASSWORD = "StrongPassword123!"


def test_registration_and_login_do_not_require_email_delivery(
    client: TestClient,
    db_session: Session,
) -> None:
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "new-user@example.com",
            "full_name": "New User",
            "password": PASSWORD,
        },
    )
    assert registration.status_code == 201, registration.text

    user = db_session.scalar(select(User).where(User.email == "new-user@example.com"))
    assert user is not None
    assert user.password_hash != PASSWORD

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "new-user@example.com", "password": PASSWORD},
    )
    assert login.status_code == 200, login.text


def test_email_verification_endpoints_are_removed(client: TestClient) -> None:
    for path, payload in (
        ("/api/v1/auth/verify-email", {"token": "obsolete-token"}),
        ("/api/v1/auth/resend-verification", {"email": "user@example.com"}),
    ):
        response = client.post(path, json=payload)
        assert response.status_code == 404
