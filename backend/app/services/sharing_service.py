from datetime import datetime
import uuid

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError
from app.models.document_share import DocumentShare, SharePermission
from app.repositories.share_repo import ShareRepository
from app.repositories.user_repo import UserRepository
from app.services.audit_service import AuditService


class SharingService:
    """Creates, updates, lists, and revokes document shares while retaining full history."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._shares = ShareRepository(db)
        self._users = UserRepository(db)
        self._audit = AuditService(db)

    def list_for_document(self, document_id: uuid.UUID) -> list[DocumentShare]:
        return self._shares.list_for_document(document_id)

    def list_shared_with_user(self, recipient_id: uuid.UUID) -> list[DocumentShare]:
        return self._shares.list_shared_with_user(recipient_id)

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
        if recipient is None or not recipient.is_active:
            raise NotFoundError("Recipient account not found.")
        if recipient.email_verified_at is None:
            raise NotFoundError("Recipient account not found.")
        if recipient.id == document_owner_id or recipient.id == granted_by_id:
            raise ConflictError("You cannot share a document with its owner or yourself.")
        if self._shares.get_unrevoked_share(document_id, recipient.id) is not None:
            raise ConflictError("An active share already exists for this recipient.")

        try:
            share = self._shares.create(
                document_id=document_id,
                recipient_id=recipient.id,
                granted_by_id=granted_by_id,
                permission=permission,
                expires_at=expires_at,
            )
            self._audit.record(
                action="SHARE",
                resource_type="document",
                outcome="success",
                actor_id=granted_by_id,
                resource_id=document_id,
                document_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={
                    "share_id": str(share.id),
                    "recipient_id": str(recipient.id),
                    "permission": permission.value,
                },
            )
            self._db.commit()
            self._db.refresh(share)
            return share
        except IntegrityError as exc:
            self._db.rollback()
            raise ConflictError("An active share already exists for this recipient.") from exc

    def update_permission(
        self,
        *,
        document_id: uuid.UUID,
        share_id: uuid.UUID,
        updated_by_id: uuid.UUID,
        permission: SharePermission,
        expires_at: datetime | None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> DocumentShare:
        share = self._shares.get_by_id_for_update(share_id)
        if share is None or share.document_id != document_id or share.revoked_at is not None:
            raise NotFoundError("Active share not found.")

        old_permission = share.permission.value
        self._shares.update_permission(share, permission=permission, expires_at=expires_at)
        self._audit.record(
            action="SHARE_UPDATE",
            resource_type="document",
            outcome="success",
            actor_id=updated_by_id,
            resource_id=document_id,
            document_id=document_id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={
                "share_id": str(share.id),
                "recipient_id": str(share.recipient_id),
                "old_permission": old_permission,
                "new_permission": permission.value,
            },
        )
        self._db.commit()
        self._db.refresh(share)
        return share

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

        if self._shares.revoke_if_active(
            share_id=share_id,
            document_id=document_id,
            revoked_by_id=revoked_by_id,
        ):
            self._audit.record(
                action="REVOKE",
                resource_type="document",
                outcome="success",
                actor_id=revoked_by_id,
                resource_id=document_id,
                document_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={
                    "share_id": str(share.id),
                    "recipient_id": str(share.recipient_id),
                },
            )
            self._db.commit()
            self._db.refresh(share)
        return share
