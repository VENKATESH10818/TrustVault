import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document


class DocumentRepository:
    """Database operations for Document metadata."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_active_by_id(self, document_id: uuid.UUID) -> Document | None:
        stmt = select(Document).where(
            Document.id == document_id,
            Document.is_deleted.is_(False),
        )
        return self._db.scalar(stmt)

    def create(
        self,
        owner_id: uuid.UUID,
        title: str,
        original_filename: str,
        storage_key: str,
        content_type: str,
        size_bytes: int,
        sha256_checksum: str,
    ) -> Document:
        doc = Document(
            owner_id=owner_id,
            title=title,
            original_filename=original_filename,
            storage_key=storage_key,
            content_type=content_type,
            size_bytes=size_bytes,
            sha256_checksum=sha256_checksum,
        )
        self._db.add(doc)
        self._db.flush()
        return doc
