from datetime import datetime, timedelta, timezone
import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.document_share import DocumentShare, SharePermission
from app.models.user import User
from app.services import auth_service
from app.verify_audit import main as verify_audit_main

PASSWORD = "StrongPassword123!"


def _register(client: TestClient, email: str, full_name: str = "Adv User") -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": PASSWORD},
    )
    assert res.status_code == 201, res.text
    verification = client.post(
        "/api/v1/auth/verify-email",
        json={"token": client.app.state.test_email_sender.latest_token},
    )
    assert verification.status_code == 200, verification.text
    return res.json()


def _login(client: TestClient, email: str) -> str:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": PASSWORD},
    )
    assert res.status_code == 200, res.text
    return res.json()["csrf_token"]


def _upload_txt(
    client: TestClient, csrf: str, title: str = "Confidential", content: bytes = b"secret-bytes"
) -> dict:
    res = client.post(
        "/api/v1/documents",
        data={"title": title},
        files={"file": ("secret.txt", content, "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_g1_adversarial_body_manipulation_and_alternate_routes(client: TestClient) -> None:
    alice = _register(client, "alice_adv1@example.com", "Alice")
    bob = _register(client, "bob_adv1@example.com", "Bob")

    alice_csrf = _login(client, alice["email"])
    doc = _upload_txt(client, alice_csrf, title="Alice Vault", content=b"classified-payload")
    doc_id = doc["id"]

    # Bob cannot impersonate Alice via extra fields in registration, profile, or share requests
    bad_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "eve_adv1@example.com",
            "full_name": "Eve",
            "password": PASSWORD,
            "role": "admin",
            "id": alice["id"],
        },
    )
    assert bad_reg.status_code == 422

    bob_csrf = _login(client, bob["email"])
    bad_profile = client.patch(
        "/api/v1/users/me",
        json={"full_name": "Bob", "role": "admin", "id": alice["id"]},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert bad_profile.status_code == 422

    # Bob cannot pass owner_id in upload to assign ownership to Alice
    spoof_upload = client.post(
        "/api/v1/documents",
        data={"title": "Spoofed", "owner_id": alice["id"]},
        files={"file": ("bob.txt", b"bob-bytes", "text/plain")},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert spoof_upload.status_code == 201
    assert spoof_upload.json()["owner_id"] == bob["id"]

    # Bob cannot access Alice's document via any alternate or storage route
    for path in (
        f"/api/v1/documents/{doc_id}",
        f"/api/v1/documents/{doc_id}/view",
        f"/api/v1/documents/{doc_id}/download",
        f"/api/v1/documents/{doc_id}/shares",
        f"/api/v1/audit-logs?document_id={doc_id}",
        f"/private_storage/{doc_id}",
        "/private_storage/",
    ):
        res = client.get(path)
        assert res.status_code in (403, 404)
        assert b"classified-payload" not in res.content


def test_g2_existing_session_and_expired_share_rejected_immediately(
    client: TestClient,
    db_session: Session,
) -> None:
    owner = _register(client, "owner_adv2@example.com", "Owner")
    recipient = _register(client, "recip_adv2@example.com", "Recipient")

    owner_csrf = _login(client, owner["email"])
    doc = _upload_txt(client, owner_csrf, title="Time-Bound Doc", content=b"time-bound-secret")
    doc_id = doc["id"]

    # Share with DOWNLOAD permission
    share_res = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": recipient["email"], "permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_res.status_code == 201
    share_id = uuid.UUID(share_res.json()["id"])

    # Capture recipient's active session cookie
    _login(client, recipient["email"])
    recipient_cookies = dict(client.cookies)
    assert client.get(f"/api/v1/documents/{doc_id}/download", cookies=recipient_cookies).status_code == 200

    # Expire the share in DB (simulating time passing) -> live DB check must deny
    db_session.execute(
        update(DocumentShare)
        .where(DocumentShare.id == share_id)
        .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    )
    db_session.commit()

    # Existing session cookie is immediately rejected
    assert client.get(f"/api/v1/documents/{doc_id}/view", cookies=recipient_cookies).status_code == 404
    assert client.get(f"/api/v1/documents/{doc_id}/download", cookies=recipient_cookies).status_code == 404
    assert client.get("/api/v1/documents/shared-with-me", cookies=recipient_cookies).json() == []


def test_csrf_protection_enforced_on_state_changing_endpoints(client: TestClient) -> None:
    alice = _register(client, "alice_csrf@example.com", "Alice")
    csrf = _login(client, alice["email"])
    doc = _upload_txt(client, csrf, title="CSRF Doc")
    doc_id = doc["id"]

    # Missing CSRF header -> 403
    assert (
        client.patch(f"/api/v1/documents/{doc_id}", json={"title": "No CSRF"}).status_code == 403
    )
    assert client.delete(f"/api/v1/documents/{doc_id}").status_code == 403
    assert client.post("/api/v1/auth/logout").status_code == 403

    # Tampered CSRF header -> 403
    assert (
        client.patch(
            f"/api/v1/documents/{doc_id}",
            json={"title": "Bad CSRF"},
            headers={"X-CSRF-Token": "tampered-token"},
        ).status_code
        == 403
    )


def test_sqli_like_wildcard_and_security_headers(client: TestClient) -> None:
    alice = _register(client, "alice_sqli@example.com", "Alice")
    _register(client, "bob_sqli@example.com", "Bob")
    csrf = _login(client, alice["email"])

    # SQL injection payloads in search & audit filters must never execute SQL or 500
    sqli_search = client.get("/api/v1/users/search?q=' OR '1'='1")
    assert sqli_search.status_code == 200
    assert sqli_search.json() == []

    # LIKE wildcard escaping: '%' should not match all users
    wildcard_search = client.get("/api/v1/users/search?q=%25")
    assert wildcard_search.status_code == 200
    assert wildcard_search.json() == []

    sqli_audit = client.get("/api/v1/audit-logs?action='; DROP TABLE audit_logs;--")
    assert sqli_audit.status_code == 200
    assert sqli_audit.json()["total"] == 0

    # Security headers are present on API and document delivery responses
    doc = _upload_txt(client, csrf, title="Headers Doc", content=b"header-check")
    view_res = client.get(f"/api/v1/documents/{doc['id']}/view")
    assert view_res.status_code == 200
    assert view_res.headers["x-content-type-options"] == "nosniff"
    assert view_res.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in view_res.headers["content-security-policy"]
    assert "no-store" in view_res.headers["cache-control"]
    assert "private" in view_res.headers["cache-control"]


def test_registration_rate_limit_blocks_spam(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(auth_service.register_rate_limiter, "_max_attempts", 3)
    for i in range(3):
        res = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"spam{i}@example.com",
                "full_name": f"Spam {i}",
                "password": PASSWORD,
            },
        )
        assert res.status_code == 201

    blocked = client.post(
        "/api/v1/auth/register",
        json={
            "email": "spam_blocked@example.com",
            "full_name": "Spam Blocked",
            "password": PASSWORD,
        },
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_g5_cli_audit_verification_command(
    client: TestClient,
    db_session: Session,
    migration_session: Session,
    monkeypatch,
    capsys,
) -> None:
    alice = _register(client, "alice_cli@example.com", "Alice")
    csrf = _login(client, alice["email"])
    _upload_txt(client, csrf, title="CLI Audited Doc")

    from contextlib import contextmanager

    @contextmanager
    def _test_session_cm():
        yield db_session

    monkeypatch.setattr("app.verify_audit.SessionLocal", _test_session_cm)

    exit_code = verify_audit_main(["--json"])
    assert exit_code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["checked_count"] >= 3

    # Tamper with an audit entry using migration_session and verify CLI catches it
    entry = db_session.scalar(select(AuditLog).order_by(AuditLog.sequence_number.desc()).limit(1))
    assert entry is not None
    dialect = db_session.bind.dialect.name if db_session.bind is not None else ""
    if dialect == "sqlite":
        migration_session.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update"))
    else:
        migration_session.execute(
            text("ALTER TABLE public.audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
        )
    migration_session.execute(
        update(AuditLog).where(AuditLog.id == entry.id).values(action="TAMPERED_CLI")
    )
    if dialect != "sqlite":
        migration_session.execute(
            text("ALTER TABLE public.audit_logs ENABLE TRIGGER trg_audit_logs_immutable")
        )
    migration_session.commit()
    db_session.expire_all()

    fail_code = verify_audit_main(["--json"])
    assert fail_code == 1
    fail_out = json.loads(capsys.readouterr().out)
    assert fail_out["valid"] is False
    assert fail_out["first_invalid_id"] == str(entry.id)
