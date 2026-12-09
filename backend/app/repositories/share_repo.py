from datetime import datetime, timezone
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.document import Document
from app.models.document_share import DocumentShare, SharePermission


class ShareRepository:
    """Database operations for DocumentShare records (never cached)."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_active_share(self, document_id: uuid.UUID, recipient_id: uuid.UUID) -> DocumentShare | None:
        """Fetch the currently active, non-revoked, non-expired share directly from PostgreSQL."""
        now = datetime.now(timezone.utc)
        stmt = select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.recipient_id == recipient_id,
            DocumentShare.revoked_at.is_(None),
            or_(DocumentShare.expires_at.is_(None), DocumentShare.expires_at > now),
        )
        return self._db.scalar(stmt)

    def get_unrevoked_share(self, document_id: uuid.UUID, recipient_id: uuid.UUID) -> DocumentShare | None:
        stmt = select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.recipient_id == recipient_id,
            DocumentShare.revoked_at.is_(None),
        )
        return self._db.scalar(stmt)

    def get_by_id(self, share_id: uuid.UUID) -> DocumentShare | None:
        return self._db.get(DocumentShare, share_id)

    def get_by_id_for_update(self, share_id: uuid.UUID) -> DocumentShare | None:
        stmt = select(DocumentShare).where(DocumentShare.id == share_id).with_for_update()
        return self._db.scalar(stmt)

    def list_for_document(self, document_id: uuid.UUID) -> list[DocumentShare]:
        stmt = (
            select(DocumentShare)
            .options(joinedload(DocumentShare.recipient))
            .where(DocumentShare.document_id == document_id)
            .order_by(DocumentShare.created_at.desc())
        )
        return list(self._db.scalars(stmt).all())

    def count_active_by_document_ids(self, document_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
        if not document_ids:
            return {}
        now = datetime.now(timezone.utc)
        stmt = (
            select(DocumentShare.document_id, func.count(DocumentShare.id))
            .where(
                DocumentShare.document_id.in_(document_ids),
                DocumentShare.revoked_at.is_(None),
                or_(DocumentShare.expires_at.is_(None), DocumentShare.expires_at > now),
            )
            .group_by(DocumentShare.document_id)
        )
        return {doc_id: int(count) for doc_id, count in self._db.execute(stmt).all()}

    def list_shared_with_user(self, recipient_id: uuid.UUID) -> list[DocumentShare]:
        now = datetime.now(timezone.utc)
        stmt = (
            select(DocumentShare)
            .join(Document, Document.id == DocumentShare.document_id)
            .options(joinedload(DocumentShare.document).joinedload(Document.owner))
            .where(
                DocumentShare.recipient_id == recipient_id,
                DocumentShare.revoked_at.is_(None),
                or_(DocumentShare.expires_at.is_(None), DocumentShare.expires_at > now),
                Document.is_deleted.is_(False),
            )
            .order_by(DocumentShare.created_at.desc())
        )
        return list(self._db.scalars(stmt).all())

    def create(
        self,
        *,
        document_id: uuid.UUID,
        recipient_id: uuid.UUID,
        granted_by_id: uuid.UUID,
        permission: SharePermission,
        expires_at: datetime | None,
    ) -> DocumentShare:
        share = DocumentShare(
            document_id=document_id,
            recipient_id=recipient_id,
            granted_by_id=granted_by_id,
            permission=permission,
            expires_at=expires_at,
        )
        self._db.add(share)
        self._db.flush()
        return share

    def update_permission(
        self,
        share: DocumentShare,
        *,
        permission: SharePermission,
        expires_at: datetime | None,
    ) -> None:
        share.permission = permission
        share.expires_at = expires_at
        self._db.add(share)
        self._db.flush()

    def revoke(self, share: DocumentShare, revoked_by_id: uuid.UUID) -> None:
        share.revoked_at = datetime.now(timezone.utc)
        share.revoked_by_id = revoked_by_id
        self._db.add(share)
        self._db.flush()

    def revoke_if_active(
        self,
        *,
        share_id: uuid.UUID,
        document_id: uuid.UUID,
        revoked_by_id: uuid.UUID,
    ) -> bool:
        """Atomically revoke an active share; returns True only if this call revoked it."""
        from sqlalchemy import update

        now = datetime.now(timezone.utc)
        stmt = (
            update(DocumentShare)
            .where(
                DocumentShare.id == share_id,
                DocumentShare.document_id == document_id,
                DocumentShare.revoked_at.is_(None),
            )
            .values(revoked_at=now, revoked_by_id=revoked_by_id)
        )
        result = self._db.execute(stmt)
        self._db.flush()
        return (result.rowcount or 0) == 1

    def revoke_all_for_document(self, document_id: uuid.UUID, revoked_by_id: uuid.UUID) -> int:
        now = datetime.now(timezone.utc)
        stmt = select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.revoked_at.is_(None),
        )
        shares = list(self._db.scalars(stmt).all())
        for share in shares:
            share.revoked_at = now
            share.revoked_by_id = revoked_by_id
            self._db.add(share)
        self._db.flush()
        return len(shares)
