import uuid

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.document import Document
from app.repositories.document_repo import DocumentRepository
from app.repositories.share_repo import ShareRepository
from app.services.audit_service import AuditService
from app.storage.base import StorageBackend


class DocumentService:
    """Coordinates private file storage, document metadata, and audited access."""

    def __init__(self, db: Session, storage: StorageBackend | None = None) -> None:
        self._db = db
        self._storage = storage
        self._documents = DocumentRepository(db)
        self._shares = ShareRepository(db)
        self._audit = AuditService(db)

    def upload(
        self,
        *,
        owner_id: uuid.UUID,
        title: str,
        filename: str,
        content: bytes,
        declared_content_type: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> Document:
        if self._storage is None:
            raise RuntimeError("Storage backend is required for document upload.")
        stored = self._storage.save(
            filename=filename,
            content=content,
            declared_content_type=declared_content_type,
        )
        try:
            document = self._documents.create(
                owner_id=owner_id,
                title=title,
                original_filename=stored.sanitized_filename,
                storage_key=stored.storage_key,
                content_type=stored.detected_content_type,
                size_bytes=stored.size_bytes,
                sha256_checksum=stored.sha256_checksum,
            )
            self._audit.record(
                action="UPLOAD",
                resource_type="document",
                outcome="success",
                actor_id=owner_id,
                resource_id=document.id,
                document_id=document.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={
                    "content_type": stored.detected_content_type,
                    "size_bytes": stored.size_bytes,
                },
            )
            self._db.commit()
            self._db.refresh(document)
            return document
        except SQLAlchemyError:
            self._db.rollback()
            self._storage.delete(stored.storage_key)
            raise

    def update_metadata(
        self,
        *,
        document: Document,
        actor_id: uuid.UUID,
        title: str,
        as_admin: bool = False,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> Document:
        old_title = document.title
        document.title = title
        self._db.add(document)
        self._db.flush()
        self._audit.record(
            action="UPDATE",
            resource_type="document",
            outcome="success",
            actor_id=actor_id,
            resource_id=document.id,
            document_id=document.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"old_title": old_title, "new_title": title, "as_admin": as_admin},
        )
        self._db.commit()
        self._db.refresh(document)
        return document

    def delete(
        self,
        *,
        document: Document,
        actor_id: uuid.UUID,
        as_admin: bool = False,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        storage_key = document.storage_key
        revoked_count = self._shares.revoke_all_for_document(document.id, actor_id)
        self._documents.soft_delete(document)
        self._audit.record(
            action="DELETE",
            resource_type="document",
            outcome="success",
            actor_id=actor_id,
            resource_id=document.id,
            document_id=document.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"revoked_shares": revoked_count, "as_admin": as_admin},
        )
        self._db.commit()
        if self._storage is not None:
            self._storage.delete(storage_key)

    def record_view(
        self,
        *,
        document: Document,
        actor_id: uuid.UUID,
        effective_permission: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        self._audit.record(
            action="VIEW",
            resource_type="document",
            outcome="success",
            actor_id=actor_id,
            resource_id=document.id,
            document_id=document.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"permission": effective_permission},
        )
        self._db.commit()

    def record_download(
        self,
        *,
        document: Document,
        actor_id: uuid.UUID,
        effective_permission: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        self._audit.record(
            action="DOWNLOAD",
            resource_type="document",
            outcome="success",
            actor_id=actor_id,
            resource_id=document.id,
            document_id=document.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"permission": effective_permission},
        )
        self._db.commit()

    def list_owned_with_share_counts(self, owner_id: uuid.UUID) -> list[tuple[Document, int]]:
        docs = self._documents.list_owned_by_user(owner_id)
        counts = self._shares.count_active_by_document_ids([d.id for d in docs])
        return [(d, counts.get(d.id, 0)) for d in docs]
