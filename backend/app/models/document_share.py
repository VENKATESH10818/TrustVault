from datetime import datetime
import enum
import uuid

from sqlalchemy import DateTime, Enum, ForeignKey, Index, text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class SharePermission(str, enum.Enum):
    """Allowed permission levels for shared documents."""

    VIEW = "view"
    DOWNLOAD = "download"


class DocumentShare(TimestampMixin, Base):
    """
    Document permission/share record.

    Revoked shares retain their rows with `revoked_at` and `revoked_by_id` populated.
    A partial unique index enforces at most one active share (`revoked_at IS NULL`)
    per `(document_id, recipient_id)` pair while preserving full revocation history.
    """

    __tablename__ = "document_shares"
    __table_args__ = (
        Index(
            "uq_active_document_share",
            "document_id",
            "recipient_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
        Index(
            "ix_document_shares_auth_lookup",
            "document_id",
            "recipient_id",
            "revoked_at",
        ),
        Index("ix_document_shares_recipient_id", "recipient_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    granted_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    permission: Mapped[SharePermission] = mapped_column(
        Enum(
            SharePermission,
            name="share_permission",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        nullable=False,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    document = relationship("Document", back_populates="shares")
    recipient = relationship("User", foreign_keys=[recipient_id])
    granted_by = relationship("User", foreign_keys=[granted_by_id])
    revoked_by = relationship("User", foreign_keys=[revoked_by_id])
