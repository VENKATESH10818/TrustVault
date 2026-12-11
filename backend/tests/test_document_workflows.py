import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.document_share import DocumentShare
from app.storage.local import LocalPrivateStorage

PASSWORD = "StrongPassword123!"


def _register(client: TestClient, email: str) -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Test User", "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    verification = client.post(
        "/api/v1/auth/verify-email",
        json={"token": client.app.state.test_email_sender.latest_token},
    )
    assert verification.status_code == 200, verification.text
    return response.json()


def _login(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def test_upload_share_download_and_immediate_revocation(
    client: TestClient,
    db_session: Session,
    private_storage: LocalPrivateStorage,
) -> None:
    owner = _register(client, "owner@example.com")
    recipient = _register(client, "recipient@example.com")

    owner_csrf = _login(client, owner["email"])
    upload = client.post(
        "/api/v1/documents",
        data={"title": "Placement resume", "owner_id": recipient["id"]},
        files={"file": ("resume.txt", b"private resume content", "text/plain")},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert upload.status_code == 201, upload.text
    document = upload.json()
    assert document["owner_id"] == owner["id"]
    assert "storage_key" not in document

    stored = db_session.scalar(select(Document).where(Document.id == uuid.UUID(document["id"])))
    assert stored is not None
    assert private_storage.read(stored.storage_key) == b"private resume content"

    expired_share = client.post(
        f"/api/v1/documents/{document['id']}/shares",
        json={
            "recipient_email": recipient["email"],
            "permission": "view",
            "expires_at": "2020-01-01T00:00:00Z",
        },
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert expired_share.status_code == 422

    share_response = client.post(
        f"/api/v1/documents/{document['id']}/shares",
        json={"recipient_email": recipient["email"], "permission": "download"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_response.status_code == 201, share_response.text
    share_id = share_response.json()["id"]

    recipient_csrf = _login(client, recipient["email"])
    unauthorized_share = client.post(
        f"/api/v1/documents/{document['id']}/shares",
        json={"recipient_email": owner["email"], "permission": "download"},
        headers={"X-CSRF-Token": recipient_csrf},
    )
    assert unauthorized_share.status_code == 403
    view = client.get(f"/api/v1/documents/{document['id']}/view")
    assert view.status_code == 200
    assert view.content == b"private resume content"
    download = client.get(f"/api/v1/documents/{document['id']}/download")
    assert download.status_code == 200
    assert download.content == b"private resume content"

    owner_csrf = _login(client, owner["email"])
    revoke = client.delete(
        f"/api/v1/documents/{document['id']}/shares/{share_id}",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert revoke.status_code == 204
    historical_share = db_session.get(DocumentShare, uuid.UUID(share_id))
    assert historical_share is not None
    assert historical_share.revoked_at is not None

    _login(client, recipient["email"])
    assert client.get(f"/api/v1/documents/{document['id']}/view").status_code == 404
    assert client.get(f"/api/v1/documents/{document['id']}/download").status_code == 404


def test_upload_requires_authentication_and_rejects_malicious_filename(client: TestClient) -> None:
    unauthenticated = client.post(
        "/api/v1/documents",
        data={"title": "Unauthorized"},
        files={"file": ("secret.txt", b"private", "text/plain")},
    )
    assert unauthenticated.status_code == 401

    _register(client, "uploader@example.com")
    csrf_token = _login(client, "uploader@example.com")
    malicious = client.post(
        "/api/v1/documents",
        data={"title": "Traversal"},
        files={"file": ("../secret.txt", b"private", "text/plain")},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert malicious.status_code == 400
