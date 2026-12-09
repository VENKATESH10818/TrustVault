import enum
from typing import NoReturn
import uuid

from sqlalchemy.orm import Session

from app.core.exceptions import AuthorizationError, NotFoundError
from app.models.document import Document
from app.models.document_share import SharePermission
from app.models.user import User, UserRole
from app.repositories.document_repo import DocumentRepository
from app.repositories.share_repo import ShareRepository
from app.services.audit_service import AuditService


class DocumentOperation(str, enum.Enum):
    """Operations that can be performed on a document."""

    VIEW = "view"
    DOWNLOAD = "download"
    UPDATE = "update"
    DELETE = "delete"
    SHARE = "share"


class AuthorizationService:
    """
    Centralized document access authorization service.

    Every document access check queries the live PostgreSQL state (never cached)
    and verifies:
    1. Valid authenticated active user (enforced upstream by session dependency).
    2. Document exists and is not deleted.
    3. User is owner, authorized administrator, or has an active non-revoked share.
    4. Requested operation is permitted by the current permission (VIEW vs DOWNLOAD).
    5. Share has not been revoked or expired.
    """

    def __init__(self, db: Session) -> None:
        self._db = db
        self._documents = DocumentRepository(db)
        self._shares = ShareRepository(db)
        self._audit = AuditService(db)

    def authorize_document_access(
        self,
        *,
        user: User,
        document_id: uuid.UUID,
        operation: DocumentOperation,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> Document:
        document, _ = self.authorize_with_permission(
            user=user,
            document_id=document_id,
            operation=operation,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return document

    def authorize_with_permission(
        self,
        *,
        user: User,
        document_id: uuid.UUID,
        operation: DocumentOperation,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[Document, str]:
        document = self._documents.get_active_by_id(document_id)
        if document is None:
            raise NotFoundError("Document not found.")

        # Owner has full control over their document
        if document.owner_id == user.id:
            return document, "owner"

        # Administrators are authorized alongside owners for document operations.
        if user.role == UserRole.ADMIN:
            return document, "admin"

        # Live DB check for active, non-revoked, non-expired share
        share = self._shares.get_active_share(document_id=document.id, recipient_id=user.id)
        if share is None:
            self._deny(
                user,
                document,
                operation,
                "no_active_share",
                ip_address,
                user_agent,
                conceal_document=True,
            )

        # A current recipient knows the resource exists, but shares never grant owner controls.
        if operation in (DocumentOperation.UPDATE, DocumentOperation.DELETE, DocumentOperation.SHARE):
            self._deny(user, document, operation, "owner_only_operation", ip_address, user_agent)

        if operation == DocumentOperation.DOWNLOAD and share.permission != SharePermission.DOWNLOAD:
            self._deny(user, document, operation, "view_only_share", ip_address, user_agent)

        if operation == DocumentOperation.VIEW and share.permission not in (
            SharePermission.VIEW,
            SharePermission.DOWNLOAD,
        ):
            self._deny(user, document, operation, "insufficient_permission", ip_address, user_agent)

        return document, share.permission.value

    def _deny(
        self,
        user: User,
        document: Document,
        operation: DocumentOperation,
        reason: str,
        ip_address: str | None,
        user_agent: str | None,
        conceal_document: bool = False,
    ) -> NoReturn:
        self._audit.record(
            action=f"document.{operation.value}",
            resource_type="document",
            outcome="denied",
            actor_id=user.id,
            resource_id=document.id,
            document_id=document.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"reason": reason},
        )
        self._db.commit()
        if conceal_document:
            raise NotFoundError("Document not found.")
        raise AuthorizationError("You do not have permission to access this document.")
