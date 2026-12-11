from datetime import datetime, timezone
import uuid

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.user import User, UserRole

PASSWORD = "StrongPassword123!"


def _register(client: TestClient, email: str, full_name: str = "Test User") -> dict:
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


def _upload_txt(client: TestClient, csrf: str, title: str = "Secret Doc", content: bytes = b"top secret bytes") -> dict:
    res = client.post(
        "/api/v1/documents",
        data={"title": title},
        files={"file": ("secret.txt", content, "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_g1_private_document_isolation_and_unauthenticated_rejection(client: TestClient) -> None:
    alice = _register(client, "alice_g1@example.com", "Alice")
    bob = _register(client, "bob_g1@example.com", "Bob")

    alice_csrf = _login(client, alice["email"])
    doc = _upload_txt(client, alice_csrf, title="Alice Private", content=b"alice-only-payload")
    doc_id = doc["id"]

    # Logout and verify unauthenticated access is rejected everywhere
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": alice_csrf})
    for method, path in [
        ("GET", "/api/v1/documents/owned"),
        ("GET", "/api/v1/documents/shared-with-me"),
        ("GET", f"/api/v1/documents/{doc_id}"),
        ("GET", f"/api/v1/documents/{doc_id}/view"),
        ("GET", f"/api/v1/documents/{doc_id}/download"),
        ("GET", f"/api/v1/documents/{doc_id}/shares"),
        ("GET", "/api/v1/users/search"),
        ("GET", "/api/v1/audit-logs"),
    ]:
        res = client.request(method, path)
        assert res.status_code == 401, f"{method} {path} returned {res.status_code}"

    # Bob logs in and attempts direct API access to Alice's document
    bob_csrf = _login(client, bob["email"])
    nonexistent_id = str(uuid.uuid4())
    nonexistent_responses = [
        client.get(f"/api/v1/documents/{nonexistent_id}"),
        client.get(f"/api/v1/documents/{nonexistent_id}/view"),
        client.get(f"/api/v1/documents/{nonexistent_id}/download"),
    ]
    assert all(response.status_code == 404 for response in nonexistent_responses)

    for path in [
        f"/api/v1/documents/{doc_id}",
        f"/api/v1/documents/{doc_id}/view",
        f"/api/v1/documents/{doc_id}/download",
        f"/api/v1/documents/{doc_id}/shares",
    ]:
        res = client.get(path)
        assert res.status_code == 404, f"GET {path} returned {res.status_code}"
        assert res.json() == {"detail": "Document not found."}
        assert b"alice-only-payload" not in res.content
        assert b"Alice Private" not in res.content

    denied_mutations = [
        client.post(
            f"/api/v1/documents/{doc_id}/shares",
            json={"recipient_email": alice["email"], "permission": "view"},
            headers={"X-CSRF-Token": bob_csrf},
        ),
        client.patch(
            f"/api/v1/documents/{doc_id}",
            json={"title": "Disclosed?"},
            headers={"X-CSRF-Token": bob_csrf},
        ),
        client.delete(
            f"/api/v1/documents/{doc_id}",
            headers={"X-CSRF-Token": bob_csrf},
        ),
    ]
    assert all(
        (response.status_code, response.json())
        == (404, {"detail": "Document not found."})
        for response in denied_mutations
    )

    # Random/guessed document IDs never leak content or succeed
    random_id = uuid.uuid4()
    random_responses = [
        client.get(f"/api/v1/documents/{random_id}"),
        client.get(f"/api/v1/documents/{random_id}/view"),
        client.get(f"/api/v1/documents/{random_id}/download"),
    ]
    assert all(response.status_code == 404 for response in random_responses)
    assert all(response.json() == {"detail": "Document not found."} for response in random_responses)
    assert all(
        response.json() == nonexistent_responses[0].json()
        for response in random_responses
    )

    # Bob's owned & shared listings do not include Alice's document
    assert client.get("/api/v1/documents/owned").json() == []
    assert client.get("/api/v1/documents/shared-with-me").json() == []
    assert bob_csrf


def test_g2_immediate_revocation_across_view_download_and_listings(client: TestClient) -> None:
    owner = _register(client, "owner_g2@example.com", "Owner")
    recipient = _register(client, "recipient_g2@example.com", "Recipient")

    owner_csrf = _login(client, owner["email"])
    doc = _upload_txt(client, owner_csrf, title="Revocable Doc", content=b"revocable-content")
    doc_id = doc["id"]

    share_res = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": recipient["email"], "permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_res.status_code == 201
    share_id = share_res.json()["id"]

    # Recipient can view and download while active
    _login(client, recipient["email"])
    view_url = f"/api/v1/documents/{doc_id}/view"
    download_url = f"/api/v1/documents/{doc_id}/download"
    assert client.get(view_url).status_code == 200
    assert client.get(download_url).status_code == 200
    assert len(client.get("/api/v1/documents/shared-with-me").json()) == 1

    # Owner revokes share
    owner_csrf = _login(client, owner["email"])
    revoke_res = client.delete(
        f"/api/v1/documents/{doc_id}/shares/{share_id}",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert revoke_res.status_code == 204

    # Recipient immediately loses access on all endpoints and listings
    _login(client, recipient["email"])
    revoked_responses = [
        client.get(f"/api/v1/documents/{doc_id}"),
        client.get(view_url),
        client.get(download_url),
    ]
    assert all(response.status_code == 404 for response in revoked_responses)
    assert all(response.json() == {"detail": "Document not found."} for response in revoked_responses)
    nonexistent_responses = [
        client.get(f"/api/v1/documents/{uuid.uuid4()}"),
        client.get(f"/api/v1/documents/{uuid.uuid4()}/view"),
        client.get(f"/api/v1/documents/{uuid.uuid4()}/download"),
    ]
    for response in nonexistent_responses:
        assert response.status_code == 404
        assert response.json() == revoked_responses[0].json()
    assert client.get("/api/v1/documents/shared-with-me").json() == []


def test_g3_view_vs_download_permission_enforcement_and_escalation_rejection(client: TestClient) -> None:
    owner = _register(client, "owner_g3@example.com", "Owner")
    viewer = _register(client, "viewer_g3@example.com", "Viewer")

    owner_csrf = _login(client, owner["email"])
    doc = _upload_txt(client, owner_csrf, title="View Only Doc", content=b"view-only-bytes")
    doc_id = doc["id"]

    share_res = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": viewer["email"], "permission": "view"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_res.status_code == 201
    share_id = share_res.json()["id"]

    # Viewer can view inline, but cannot download
    viewer_csrf = _login(client, viewer["email"])
    view_res = client.get(f"/api/v1/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert view_res.content == b"view-only-bytes"
    assert view_res.headers["content-disposition"].startswith("inline;")
    assert "no-store" in view_res.headers["cache-control"]

    dl_res = client.get(f"/api/v1/documents/{doc_id}/download")
    assert dl_res.status_code == 403

    # Viewer cannot escalate their own share permission
    esc_res = client.patch(
        f"/api/v1/documents/{doc_id}/shares/{share_id}",
        json={"permission": "download"},
        headers={"X-CSRF-Token": viewer_csrf},
    )
    assert esc_res.status_code == 403

    # Owner upgrades permission to DOWNLOAD
    owner_csrf = _login(client, owner["email"])
    upd_res = client.patch(
        f"/api/v1/documents/{doc_id}/shares/{share_id}",
        json={"permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["permission"] == "download"

    # Viewer can now both view and download
    _login(client, viewer["email"])
    assert client.get(f"/api/v1/documents/{doc_id}/view").status_code == 200
    dl_ok = client.get(f"/api/v1/documents/{doc_id}/download")
    assert dl_ok.status_code == 200
    assert dl_ok.headers["content-disposition"].startswith("attachment;")


def test_g4_owner_admin_mutations_and_ordinary_user_denials(
    client: TestClient,
    db_session: Session,
) -> None:
    owner = _register(client, "owner_g4@example.com", "Owner")
    shared_user = _register(client, "shared_g4@example.com", "Shared User")
    outsider = _register(client, "outsider_g4@example.com", "Outsider")

    owner_csrf = _login(client, owner["email"])
    doc = _upload_txt(client, owner_csrf, title="Owner Controlled")
    admin_owned_doc = _upload_txt(client, owner_csrf, title="Admin Deletion Target")
    doc_id = doc["id"]

    # Owner cannot share with themselves
    self_share = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": owner["email"], "permission": "view"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert self_share.status_code == 409

    # Share with shared_user with DOWNLOAD permission
    share_res = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": shared_user["email"], "permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_res.status_code == 201
    share_id = share_res.json()["id"]

    # Even a DOWNLOAD recipient cannot share, list shares, update share, revoke, update metadata, or delete
    shared_csrf = _login(client, shared_user["email"])
    assert (
        client.post(
            f"/api/v1/documents/{doc_id}/shares",
            json={"recipient_email": outsider["email"], "permission": "view"},
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert client.get(f"/api/v1/documents/{doc_id}/shares").status_code == 403
    assert (
        client.patch(
            f"/api/v1/documents/{doc_id}/shares/{share_id}",
            json={"permission": "view"},
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/documents/{doc_id}/shares/{share_id}",
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/documents/{doc_id}",
            json={"title": "Hijacked Title"},
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/documents/{doc_id}",
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )

    # Ordinary user cannot access admin endpoints
    assert client.get("/api/v1/admin/status").status_code == 403
    assert client.get("/api/v1/audit-logs/verify").status_code == 403

    # Recipient search never exposes sensitive fields
    search_res = client.get("/api/v1/users/search?q=outsider_g4")
    assert search_res.status_code == 200
    items = search_res.json()
    assert len(items) == 1
    assert set(items[0].keys()) == {"id", "email", "full_name"}

    # Authorized admin can access admin endpoints
    admin_user = User(
        email="admin_g4@example.com",
        full_name="Admin User",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        is_active=True,
        email_verified_at=datetime.now(timezone.utc),
    )
    db_session.add(admin_user)
    db_session.commit()

    admin_csrf = _login(client, "admin_g4@example.com")
    assert client.get("/api/v1/admin/status").status_code == 200
    assert client.get("/api/v1/audit-logs/verify").status_code == 200
    assert client.get(f"/api/v1/documents/{doc_id}").status_code == 200
    assert client.get(f"/api/v1/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/v1/documents/{doc_id}/download").status_code == 200
    admin_share = client.post(
        f"/api/v1/documents/{doc_id}/shares",
        json={"recipient_email": outsider["email"], "permission": "view"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert admin_share.status_code == 201, admin_share.text
    admin_share_id = admin_share.json()["id"]
    assert client.get(f"/api/v1/documents/{doc_id}/shares").status_code == 200
    assert (
        client.patch(
            f"/api/v1/documents/{doc_id}",
            json={"title": "Admin Updated Title"},
            headers={"X-CSRF-Token": admin_csrf},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/documents/{doc_id}/shares/{admin_share_id}",
            headers={"X-CSRF-Token": admin_csrf},
        ).status_code
        == 204
    )

    assert (
        client.delete(
            f"/api/v1/documents/{admin_owned_doc['id']}",
            headers={"X-CSRF-Token": admin_csrf},
        ).status_code
        == 204
    )
    assert client.get(f"/api/v1/documents/{admin_owned_doc['id']}").status_code == 404

    # Owner can revoke and delete; ordinary users cannot perform any of these operations.
    owner_csrf = _login(client, owner["email"])
    owner_revoke = client.delete(
        f"/api/v1/documents/{doc_id}/shares/{share_id}",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert owner_revoke.status_code == 204
    assert (
        client.delete(
            f"/api/v1/documents/{doc_id}",
            headers={"X-CSRF-Token": owner_csrf},
        ).status_code
        == 204
    )
    assert client.get(f"/api/v1/documents/{doc_id}").status_code == 404
    _login(client, shared_user["email"])
    assert client.get(f"/api/v1/documents/{doc_id}/view").status_code == 404
