from datetime import datetime, timezone
import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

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

    def revoke(self, share: DocumentShare, revoked_by_id: uuid.UUID) -> None:
        share.revoked_at = datetime.now(timezone.utc)
        share.revoked_by_id = revoked_by_id
        self._db.add(share)
        self._db.flush()
