from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import uuid

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import ConflictError
from app.core.security import hash_password
from app.models import Base
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.document_share import DocumentShare, SharePermission
from app.models.user import User
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService, DocumentOperation
from app.services.document_service import DocumentService
from app.services.sharing_service import SharingService
from app.storage.local import LocalPrivateStorage

PASSWORD_HASH = hash_password("StrongPassword123!")


def _concurrent_session_factory(db_session: Session, tmp_path: Path):
    """
    Return (sessionmaker, cleanup_engine_or_None).

    When running against PostgreSQL, uses the real test engine pool.
    When running against SQLite :memory: (which uses StaticPool), creates a
    file-backed SQLite engine in tmp_path so threads use independent connections.
    """
    engine = db_session.get_bind()
    cleanup_engine = None
    if engine.dialect.name == "sqlite" and engine.url.database == ":memory:":
        cleanup_engine = create_engine(
            f"sqlite+pysqlite:///{tmp_path / 'concurrent.sqlite'}",
            connect_args={"check_same_thread": False, "timeout": 30},
        )

        @event.listens_for(cleanup_engine, "connect")
        def _enable_fk(dbapi_conn, _rec) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(cleanup_engine)
        engine = cleanup_engine

    return sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False), cleanup_engine


def _create_user(SessionFactory, email: str) -> User:
    with SessionFactory() as db:
        user = User(
            email=email,
            full_name="Concurrent User",
            password_hash=PASSWORD_HASH,
            is_active=True,
            email_verified_at=datetime.now(timezone.utc),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user


def test_concurrent_uploads_produce_consistent_files_and_valid_audit_chain(
    db_session: Session,
    tmp_path: Path,
) -> None:
    SessionFactory, cleanup_engine = _concurrent_session_factory(db_session, tmp_path)
    storage = LocalPrivateStorage(root_dir=tmp_path / "concurrent_storage", max_size_bytes=1024 * 1024)

    try:
        owner = _create_user(SessionFactory, "concurrent_uploader@example.com")

        def _do_upload(idx: int) -> uuid.UUID:
            with SessionFactory() as db:
                doc = DocumentService(db, storage).upload(
                    owner_id=owner.id,
                    title=f"Concurrent Doc {idx}",
                    filename=f"doc_{idx}.txt",
                    content=f"payload-{idx}".encode("utf-8"),
                    declared_content_type="text/plain",
                )
                return doc.id

        with ThreadPoolExecutor(max_workers=6) as pool:
            doc_ids = list(pool.map(_do_upload, range(8)))

        assert len(set(doc_ids)) == 8

        with SessionFactory() as db:
            docs = list(db.scalars(select(Document).where(Document.owner_id == owner.id)).all())
            assert len(docs) == 8
            assert len({d.storage_key for d in docs}) == 8
            for d in docs:
                assert storage.exists(d.storage_key)

            verification = AuditService(db).verify_chain()
            assert verification.valid is True
            assert verification.checked_count == 8
    finally:
        if cleanup_engine is not None:
            cleanup_engine.dispose()


def test_concurrent_duplicate_shares_allow_only_one_active_share(
    db_session: Session,
    tmp_path: Path,
) -> None:
    SessionFactory, cleanup_engine = _concurrent_session_factory(db_session, tmp_path)
    try:
        owner = _create_user(SessionFactory, "share_owner@example.com")
        recipient = _create_user(SessionFactory, "share_recipient@example.com")
        with SessionFactory() as db:
            doc = Document(
                owner_id=owner.id,
                title="Shared Doc",
                original_filename="shared.txt",
                storage_key=uuid.uuid4().hex,
                content_type="text/plain",
                size_bytes=10,
                sha256_checksum="a" * 64,
            )
            db.add(doc)
            db.commit()
            doc_id = doc.id

        def _try_share(_idx: int) -> str:
            with SessionFactory() as db:
                try:
                    SharingService(db).grant(
                        document_id=doc_id,
                        granted_by_id=owner.id,
                        document_owner_id=owner.id,
                        recipient_email=recipient.email,
                        permission=SharePermission.VIEW,
                        expires_at=None,
                    )
                    return "created"
                except (ConflictError, SQLAlchemyError):
                    db.rollback()
                    return "conflict"

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_try_share, range(4)))

        assert results.count("created") == 1
        assert results.count("conflict") == 3

        with SessionFactory() as db:
            active_shares = list(
                db.scalars(
                    select(DocumentShare).where(
                        DocumentShare.document_id == doc_id,
                        DocumentShare.recipient_id == recipient.id,
                        DocumentShare.revoked_at.is_(None),
                    )
                ).all()
            )
            assert len(active_shares) == 1
            assert AuditService(db).verify_chain().valid is True
    finally:
        if cleanup_engine is not None:
            cleanup_engine.dispose()


def test_concurrent_revocation_and_access_check(
    db_session: Session,
    tmp_path: Path,
) -> None:
    SessionFactory, cleanup_engine = _concurrent_session_factory(db_session, tmp_path)
    try:
        owner = _create_user(SessionFactory, "rev_owner@example.com")
        recipient = _create_user(SessionFactory, "rev_recipient@example.com")
        with SessionFactory() as db:
            doc = Document(
                owner_id=owner.id,
                title="Revoke Race",
                original_filename="race.txt",
                storage_key=uuid.uuid4().hex,
                content_type="text/plain",
                size_bytes=10,
                sha256_checksum="b" * 64,
            )
            db.add(doc)
            db.flush()
            share = SharingService(db).grant(
                document_id=doc.id,
                granted_by_id=owner.id,
                document_owner_id=owner.id,
                recipient_email=recipient.email,
                permission=SharePermission.DOWNLOAD,
                expires_at=None,
            )
            doc_id = doc.id
            share_id = share.id

        def _revoke(_idx: int) -> str:
            with SessionFactory() as db:
                SharingService(db).revoke(
                    document_id=doc_id,
                    share_id=share_id,
                    revoked_by_id=owner.id,
                )
                return "revoked"

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(_revoke, range(3)))

        with SessionFactory() as db:
            with pytest.raises(Exception):
                AuthorizationService(db).authorize_document_access(
                    user=recipient,
                    document_id=doc_id,
                    operation=DocumentOperation.VIEW,
                )
            revoke_audits = list(
                db.scalars(select(AuditLog).where(AuditLog.action == "REVOKE")).all()
            )
            assert len(revoke_audits) == 1
            assert AuditService(db).verify_chain().valid is True
    finally:
        if cleanup_engine is not None:
            cleanup_engine.dispose()


def test_failed_upload_transaction_rollback_cleans_up_orphaned_file(
    db_session: Session,
    tmp_path: Path,
) -> None:
    storage = LocalPrivateStorage(root_dir=tmp_path / "rollback_storage", max_size_bytes=1024 * 1024)
    nonexistent_owner_id = uuid.uuid4()

    # Nonexistent owner_id violates FK constraint on commit/flush -> must roll back and delete file
    with pytest.raises(SQLAlchemyError):
        DocumentService(db_session, storage).upload(
            owner_id=nonexistent_owner_id,
            title="Rollback Doc",
            filename="rollback.txt",
            content=b"should not remain on disk",
            declared_content_type="text/plain",
        )

    assert list((tmp_path / "rollback_storage").iterdir()) == []
    assert list(db_session.scalars(select(AuditLog).where(AuditLog.action == "UPLOAD")).all()) == []
