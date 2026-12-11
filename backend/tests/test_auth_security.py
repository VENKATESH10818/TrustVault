import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import verify_password
from app.models.document import Document
from app.models.session import UserSession
from app.models.user import User, UserRole
from app.storage.local import LocalPrivateStorage

settings = get_settings()

VALID_PASSWORD = "StrongPassword123!"


def _register_user(client: TestClient, email: str, full_name: str = "Alice User") -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": VALID_PASSWORD},
    )
    assert res.status_code == 201, res.text
    verification = client.post(
        "/api/v1/auth/verify-email",
        json={"token": client.app.state.test_email_sender.latest_token},
    )
    assert verification.status_code == 200, verification.text
    return res.json()


def _login_user(client: TestClient, email: str, password: str = VALID_PASSWORD) -> str:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert res.status_code == 200, res.text
    return res.json()["csrf_token"]


def test_passwords_are_never_stored_in_plaintext(client: TestClient, db_session: Session) -> None:
    _register_user(client, "alice@example.com")

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash != VALID_PASSWORD
    assert user.password_hash.startswith("$argon2id$")
    assert verify_password(VALID_PASSWORD, user.password_hash)


def test_session_secrets_are_never_stored_in_plaintext(client: TestClient, db_session: Session) -> None:
    _register_user(client, "bob@example.com", "Bob User")
    csrf_token = _login_user(client, "bob@example.com")
    raw_session_cookie = client.cookies.get(settings.SESSION_COOKIE_NAME)
    assert raw_session_cookie is not None

    session_row = db_session.scalar(select(UserSession))
    assert session_row is not None
    assert session_row.token_hash != raw_session_cookie
    assert session_row.csrf_token_hash != csrf_token
    assert len(session_row.token_hash) == 64


def test_auth_cookies_have_expected_security_attributes(client: TestClient) -> None:
    _register_user(client, "cookies@example.com")
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "cookies@example.com", "password": VALID_PASSWORD},
    )
    assert response.status_code == 200

    cookies = [value.lower() for value in response.headers.get_list("set-cookie")]
    session_cookie = next(value for value in cookies if settings.SESSION_COOKIE_NAME in value)
    csrf_cookie = next(value for value in cookies if settings.CSRF_COOKIE_NAME in value)
    assert "httponly" in session_cookie
    assert "samesite=lax" in session_cookie
    assert "httponly" not in csrf_cookie
    assert "samesite=lax" in csrf_cookie


def test_unauthenticated_requests_are_rejected(client: TestClient) -> None:
    fake_doc_id = uuid.uuid4()
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/users/me").status_code == 401
    assert client.get(f"/api/v1/documents/{fake_doc_id}").status_code == 401
    assert client.get(f"/api/v1/documents/{fake_doc_id}/download").status_code == 401
    assert client.get("/api/v1/admin/status").status_code == 401
    assert client.post("/api/v1/auth/logout").status_code == 401


def test_users_cannot_impersonate_another_user_or_escalate_role(
    client: TestClient,
    db_session: Session,
    private_storage: LocalPrivateStorage,
) -> None:
    # Attempt to supply role="admin" on registration -> rejected by schema (extra="forbid")
    escalation = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker@example.com",
            "full_name": "Attacker",
            "password": VALID_PASSWORD,
            "role": "admin",
        },
    )
    assert escalation.status_code == 422

    # Register victim and attacker normally
    victim = _register_user(client, "victim@example.com", "Victim")
    attacker = _register_user(client, "attacker@example.com", "Attacker")
    assert attacker["role"] == UserRole.USER.value

    # Victim owns a private document
    stored = private_storage.save(filename="secret.txt", content=b"victim confidential data")
    doc = Document(
        owner_id=uuid.UUID(victim["id"]),
        title="Victim Secret",
        original_filename=stored.sanitized_filename,
        storage_key=stored.storage_key,
        content_type=stored.detected_content_type,
        size_bytes=stored.size_bytes,
        sha256_checksum=stored.sha256_checksum,
    )
    db_session.add(doc)
    db_session.commit()

    # Attacker logs in
    _login_user(client, "attacker@example.com")

    # /users/me always reflects the session owner, never another user
    me_res = client.get("/api/v1/users/me")
    assert me_res.status_code == 200
    assert me_res.json()["id"] == attacker["id"]
    assert me_res.json()["email"] == "attacker@example.com"

    # Attacker cannot access admin endpoints
    assert client.get("/api/v1/admin/status").status_code == 403

    # Attacker cannot access victim's document
    assert client.get(f"/api/v1/documents/{doc.id}").status_code == 404
    assert client.get(f"/api/v1/documents/{doc.id}/download").status_code == 404


def test_session_invalidation_works_after_logout(client: TestClient) -> None:
    _register_user(client, "carol@example.com", "Carol")
    csrf_token = _login_user(client, "carol@example.com")
    old_cookie = client.cookies.get(settings.SESSION_COOKIE_NAME)
    assert old_cookie is not None

    # Authenticated before logout
    assert client.get("/api/v1/auth/me").status_code == 200

    # Logout without CSRF token is rejected
    no_csrf = client.post("/api/v1/auth/logout")
    assert no_csrf.status_code == 403

    # Logout with valid CSRF token succeeds
    logout_res = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert logout_res.status_code == 200

    # Replaying the old session cookie after logout must be rejected
    client.cookies.set(settings.SESSION_COOKIE_NAME, old_cookie)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_rate_limiting_blocks_brute_force(client: TestClient) -> None:
    _register_user(client, "ratelimit@example.com", "Rate Limited")

    for _ in range(settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS):
        res = client.post(
            "/api/v1/auth/login",
            json={"email": "ratelimit@example.com", "password": "WrongPassword123!"},
        )
        assert res.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={"email": "ratelimit@example.com", "password": "WrongPassword123!"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
