from datetime import datetime, timezone
import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.document_share import DocumentShare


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
