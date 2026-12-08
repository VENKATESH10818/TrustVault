from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr

from app.models.document_share import SharePermission


class ShareCreateRequest(BaseModel):
    """Request to share a document with a recipient."""

    model_config = ConfigDict(extra="forbid")

    recipient_email: EmailStr
    permission: SharePermission
    expires_at: datetime | None = None


class ShareResponse(BaseModel):
    """Document share metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    document_id: uuid.UUID
    recipient_id: uuid.UUID
    granted_by_id: uuid.UUID
    permission: SharePermission
    revoked_at: datetime | None
    expires_at: datetime | None
    created_at: datetime
