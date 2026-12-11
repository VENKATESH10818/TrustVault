from datetime import datetime, timezone
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.user import User, UserRole
from app.services.audit_service import AuditService

PASSWORD = "StrongPassword123!"


def _register(client: TestClient, email: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Audit Tester", "password": PASSWORD},
    )
    assert res.status_code == 201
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
    assert res.status_code == 200
    return res.json()["csrf_token"]


def test_g5_every_required_action_creates_single_valid_audit_entry(
    client: TestClient,
    db_session: Session,
) -> None:
    owner = _register(client, "owner_g5@example.com")
    recipient = _register(client, "recipient_g5@example.com")

    owner_csrf = _login(client, owner["email"])
    upload = client.post(
        "/api/v1/documents",
        data={"title": "Audited Doc"},
        files={"file": ("audited.txt", b"audit content", "text/plain")},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert upload.status_code == 201
    doc_id = uuid.UUID(upload.json()["id"])

    share = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": recipient["email"], "permission": "view"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share.status_code == 201
    share_id = share.json()["id"]

    # Upgrade to download
    upd_share = client.patch(
        f"/api/v1/documents/{doc_id}/shares/{share_id}",
        json={"permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert upd_share.status_code == 200

    # Recipient views and downloads
    _login(client, recipient["email"])
    assert client.get(f"/api/v1/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/v1/documents/{doc_id}/download").status_code == 200

    # Owner revokes
    owner_csrf = _login(client, owner["email"])
    assert (
        client.delete(
            f"/api/v1/documents/{doc_id}/shares/{share_id}",
            headers={"X-CSRF-Token": owner_csrf},
        ).status_code
        == 204
    )

    entries = list(db_session.scalars(select(AuditLog).order_by(AuditLog.sequence_number.asc())).all())
    actions = [(e.action, e.outcome) for e in entries]

    assert actions.count(("UPLOAD", "success")) == 1
    assert actions.count(("SHARE", "success")) == 1
    assert actions.count(("SHARE_UPDATE", "success")) == 1
    assert actions.count(("VIEW", "success")) == 1
    assert actions.count(("DOWNLOAD", "success")) == 1
    assert actions.count(("REVOKE", "success")) == 1
    assert actions.count(("LOGIN", "success")) == 3
    assert actions.count(("EMAIL_VERIFICATION", "success")) == 2

    for entry in entries:
        assert entry.created_at is not None
        assert len(entry.previous_hash) == 64
        assert len(entry.current_hash) == 64
        if entry.action in ("UPLOAD", "SHARE", "SHARE_UPDATE", "VIEW", "DOWNLOAD", "REVOKE"):
            assert entry.document_id == doc_id
            assert entry.actor_id is not None

    # Hash-chain verification succeeds
    verification = AuditService(db_session).verify_chain()
    assert verification.valid is True
    assert verification.checked_count == len(entries)


def test_g5_api_and_database_immutability_and_tamper_detection(
    client: TestClient,
    db_session: Session,
    migration_session: Session,
) -> None:
    user = _register(client, "immutable@example.com")
    csrf = _login(client, user["email"])
    upload = client.post(
        "/api/v1/documents",
        data={"title": "Immutable Audit"},
        files={"file": ("imm.txt", b"hello", "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert upload.status_code == 201

    entry = db_session.scalar(select(AuditLog).order_by(AuditLog.sequence_number.desc()).limit(1))
    assert entry is not None

    # API exposes no update or delete endpoints
    assert client.put(f"/api/v1/audit-logs/{entry.id}", json={"action": "TAMPER"}).status_code in (404, 405)
    assert client.patch(f"/api/v1/audit-logs/{entry.id}", json={"action": "TAMPER"}).status_code in (404, 405)
    assert client.delete(f"/api/v1/audit-logs/{entry.id}").status_code in (404, 405)

    # Database-level triggers block UPDATE and DELETE
    with pytest.raises(DatabaseError):
        db_session.execute(
            update(AuditLog).where(AuditLog.id == entry.id).values(action="TAMPERED")
        )
        db_session.commit()
    db_session.rollback()

    with pytest.raises(DatabaseError):
        db_session.execute(delete(AuditLog).where(AuditLog.id == entry.id))
        db_session.commit()
    db_session.rollback()

    dialect = db_session.bind.dialect.name if db_session.bind is not None else ""
    if dialect == "postgresql":
        runtime_role, table_owner, is_superuser, can_create_in_schema = db_session.execute(
            text(
                """
                SELECT current_user,
                       pg_get_userbyid(c.relowner),
                       r.rolsuper,
                       has_schema_privilege(current_user, 'public', 'CREATE')
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_roles r ON r.rolname = current_user
                WHERE n.nspname = 'public' AND c.relname = 'audit_logs'
                """
            )
        ).one()
        assert runtime_role != table_owner
        assert is_superuser is False
        assert can_create_in_schema is False
        for statement in (
            "ALTER TABLE public.audit_logs DISABLE TRIGGER trg_audit_logs_immutable",
            f'ALTER TABLE public.audit_logs OWNER TO "{runtime_role}"',
            (
                f'ALTER DEFAULT PRIVILEGES FOR ROLE "{table_owner}" IN SCHEMA public '
                "GRANT SELECT ON TABLES TO PUBLIC"
            ),
        ):
            try:
                db_session.execute(text(statement))
            except DatabaseError:
                db_session.rollback()
            else:
                pytest.fail(f"Runtime role unexpectedly succeeded: {statement}")

    # Chain remains valid after blocked tampering attempts
    assert AuditService(db_session).verify_chain().valid is True

    # Simulate privileged DB attacker tampering (temporarily bypassing trigger) -> verify_chain() MUST detect it
    if dialect == "sqlite":
        migration_session.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update"))
    else:
        migration_session.execute(
            text("ALTER TABLE public.audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
        )

    migration_session.execute(
        update(AuditLog).where(AuditLog.id == entry.id).values(action="TAMPERED")
    )
    if dialect != "sqlite":
        migration_session.execute(
            text("ALTER TABLE public.audit_logs ENABLE TRIGGER trg_audit_logs_immutable")
        )
    migration_session.commit()

    db_session.expire_all()
    tampered_result = AuditService(db_session).verify_chain()
    assert tampered_result.valid is False
    assert tampered_result.first_invalid_id == entry.id
    assert tampered_result.reason is not None


def test_audit_log_access_control_and_filtering(client: TestClient, db_session: Session) -> None:
    alice = _register(client, "alice_audit@example.com")
    bob = _register(client, "bob_audit@example.com")

    alice_csrf = _login(client, alice["email"])
    alice_doc = client.post(
        "/api/v1/documents",
        data={"title": "Alice Audit Doc"},
        files={"file": ("a.txt", b"alice", "text/plain")},
        headers={"X-CSRF-Token": alice_csrf},
    ).json()

    bob_csrf = _login(client, bob["email"])
    bob_doc = client.post(
        "/api/v1/documents",
        data={"title": "Bob Audit Doc"},
        files={"file": ("b.txt", b"bob", "text/plain")},
        headers={"X-CSRF-Token": bob_csrf},
    ).json()

    # Bob cannot query Alice's document audit logs
    denied = client.get(f"/api/v1/audit-logs?document_id={alice_doc['id']}")
    assert denied.status_code == 403

    # Bob's unfiltered audit logs never include Alice's document
    bob_logs = client.get("/api/v1/audit-logs").json()
    doc_ids = {item["document_id"] for item in bob_logs["items"] if item["document_id"]}
    assert alice_doc["id"] not in doc_ids
    assert bob_doc["id"] in doc_ids

    # Filtering by action works
    uploads_only = client.get("/api/v1/audit-logs?action=UPLOAD").json()
    assert uploads_only["total"] == 1
    assert uploads_only["items"][0]["action"] == "UPLOAD"

    # Admin can view all and verify chain
    admin_user = User(
        email="admin_audit@example.com",
        full_name="Admin Audit",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        is_active=True,
        email_verified_at=datetime.now(timezone.utc),
    )
    db_session.add(admin_user)
    db_session.commit()

    _login(client, "admin_audit@example.com")
    all_logs = client.get("/api/v1/audit-logs").json()
    all_doc_ids = {item["document_id"] for item in all_logs["items"] if item["document_id"]}
    assert alice_doc["id"] in all_doc_ids
    assert bob_doc["id"] in all_doc_ids

    verify_res = client.get("/api/v1/audit-logs/verify")
    assert verify_res.status_code == 200
    assert verify_res.json()["valid"] is True
