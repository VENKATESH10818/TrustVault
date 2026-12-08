import uuid

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.document import Document
from app.repositories.document_repo import DocumentRepository
from app.services.audit_service import AuditService
from app.storage.base import StorageBackend


class DocumentService:
    """Coordinates private file storage and document metadata persistence."""

    def __init__(self, db: Session, storage: StorageBackend) -> None:
        self._db = db
        self._storage = storage
        self._documents = DocumentRepository(db)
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
                action="document.upload",
                resource_type="document",
                outcome="success",
                actor_id=owner_id,
                resource_id=document.id,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self._db.commit()
            self._db.refresh(document)
            return document
        except SQLAlchemyError:
            self._db.rollback()
            self._storage.delete(stored.storage_key)
            raise
