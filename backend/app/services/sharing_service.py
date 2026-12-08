from datetime import datetime, timezone
import uuid

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError
from app.models.document_share import DocumentShare, SharePermission
from app.repositories.share_repo import ShareRepository
from app.repositories.user_repo import UserRepository
from app.services.audit_service import AuditService


class SharingService:
    """Creates and revokes document shares while retaining their history."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._shares = ShareRepository(db)
        self._users = UserRepository(db)
        self._audit = AuditService(db)

    def grant(
        self,
        *,
        document_id: uuid.UUID,
        granted_by_id: uuid.UUID,
        document_owner_id: uuid.UUID,
        recipient_email: str,
        permission: SharePermission,
        expires_at: datetime | None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> DocumentShare:
        recipient = self._users.get_by_email(recipient_email)
        if recipient is None:
            raise NotFoundError("Recipient account not found.")
        if recipient.id == document_owner_id:
            raise ConflictError("A document cannot be shared with its owner.")
        if self._shares.get_unrevoked_share(document_id, recipient.id) is not None:
            raise ConflictError("An existing share must be revoked before it can be replaced.")

        try:
            share = self._shares.create(
                document_id=document_id,
                recipient_id=recipient.id,
                granted_by_id=granted_by_id,
                permission=permission,
                expires_at=expires_at,
            )
            self._audit.record(
                action="document.share.grant",
                resource_type="document",
                outcome="success",
                actor_id=granted_by_id,
                resource_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self._db.commit()
            self._db.refresh(share)
            return share
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError("An active share already exists for this recipient.") from exc

    def revoke(
        self,
        *,
        document_id: uuid.UUID,
        share_id: uuid.UUID,
        revoked_by_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> DocumentShare:
        share = self._shares.get_by_id(share_id)
        if share is None or share.document_id != document_id:
            raise NotFoundError("Share not found.")

        if share.revoked_at is None:
            self._shares.revoke(share, revoked_by_id)
            self._audit.record(
                action="document.share.revoke",
                resource_type="document",
                outcome="success",
                actor_id=revoked_by_id,
                resource_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self._db.commit()
            self._db.refresh(share)
        return share
