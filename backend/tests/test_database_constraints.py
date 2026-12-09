from datetime import datetime, timezone
import uuid

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import AuthorizationError, NotFoundError
from app.core.security import hash_password
from app.models.document import Document
from app.models.document_share import DocumentShare, SharePermission
from app.models.user import User, UserRole
from app.services.authorization_service import AuthorizationService, DocumentOperation


def _make_user(db: Session, email: str, role: UserRole = UserRole.USER) -> User:
    user = User(
        email=email,
        full_name="Test User",
        password_hash=hash_password("StrongPassword123!"),
        role=role,
    )
    db.add(user)
    db.flush()
    return user


def _make_document(db: Session, owner: User) -> Document:
    doc = Document(
        owner_id=owner.id,
        title="Confidential",
        original_filename="confidential.pdf",
        storage_key=uuid.uuid4().hex,
        content_type="application/pdf",
        size_bytes=128,
        sha256_checksum="a" * 64,
    )
    db.add(doc)
    db.flush()
    return doc


def test_unique_email_constraint(db_session: Session) -> None:
    _make_user(db_session, "dup@example.com")
    db_session.commit()

    with pytest.raises(IntegrityError):
        _make_user(db_session, "dup@example.com")
        db_session.commit()
    db_session.rollback()


def test_document_requires_valid_owner_and_positive_size(db_session: Session) -> None:
    # Non-existent owner violates FK constraint
    orphan_doc = Document(
        owner_id=uuid.uuid4(),
        title="Orphan",
        original_filename="orphan.pdf",
        storage_key=uuid.uuid4().hex,
        content_type="application/pdf",
        size_bytes=64,
        sha256_checksum="b" * 64,
    )
    db_session.add(orphan_doc)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Zero-byte size violates CHECK (size_bytes > 0)
    owner = _make_user(db_session, "owner@example.com")
    zero_doc = Document(
        owner_id=owner.id,
        title="Zero",
        original_filename="zero.pdf",
        storage_key=uuid.uuid4().hex,
        content_type="application/pdf",
        size_bytes=0,
        sha256_checksum="c" * 64,
    )
    db_session.add(zero_doc)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_partial_unique_share_index_and_live_revocation(db_session: Session) -> None:
    owner = _make_user(db_session, "owner2@example.com")
    recipient = _make_user(db_session, "recipient@example.com")
    doc = _make_document(db_session, owner)

    # Create active share
    share1 = DocumentShare(
        document_id=doc.id,
        recipient_id=recipient.id,
        granted_by_id=owner.id,
        permission=SharePermission.VIEW,
    )
    db_session.add(share1)
    db_session.commit()

    # Duplicate active share for same (document_id, recipient_id) must fail
    dup_share = DocumentShare(
        document_id=doc.id,
        recipient_id=recipient.id,
        granted_by_id=owner.id,
        permission=SharePermission.DOWNLOAD,
    )
    db_session.add(dup_share)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Recipient can VIEW while share is active, but cannot DOWNLOAD
    authz = AuthorizationService(db_session)
    assert authz.authorize_document_access(
        user=recipient, document_id=doc.id, operation=DocumentOperation.VIEW
    ).id == doc.id
    with pytest.raises(AuthorizationError):
        authz.authorize_document_access(
            user=recipient, document_id=doc.id, operation=DocumentOperation.DOWNLOAD
        )

    # Revoke share (preserving historical row)
    share1.revoked_at = datetime.now(timezone.utc)
    share1.revoked_by_id = owner.id
    db_session.commit()

    # Immediate revocation: subsequent VIEW must be denied
    with pytest.raises(NotFoundError):
        authz.authorize_document_access(
            user=recipient, document_id=doc.id, operation=DocumentOperation.VIEW
        )

    # Re-sharing after revocation is allowed while preserving share1 history
    share2 = DocumentShare(
        document_id=doc.id,
        recipient_id=recipient.id,
        granted_by_id=owner.id,
        permission=SharePermission.DOWNLOAD,
    )
    db_session.add(share2)
    db_session.commit()

    assert authz.authorize_document_access(
        user=recipient, document_id=doc.id, operation=DocumentOperation.DOWNLOAD
    ).id == doc.id
