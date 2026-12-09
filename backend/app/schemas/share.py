from datetime import datetime, timezone
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator

from app.models.document_share import SharePermission


class ShareCreateRequest(BaseModel):
    """Request to share a document with a recipient."""

    model_config = ConfigDict(extra="forbid")

    recipient_email: EmailStr
    permission: SharePermission
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def require_timezone_on_expiration(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() is None:
            raise ValueError("Expiration timestamp must include a timezone.")
        if value is not None and value <= datetime.now(timezone.utc):
            raise ValueError("Expiration timestamp must be in the future.")
        return value


class ShareUpdateRequest(BaseModel):
    """Request to update an active share's permission or expiration."""

    model_config = ConfigDict(extra="forbid")

    permission: SharePermission
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def require_timezone_on_expiration(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() is None:
            raise ValueError("Expiration timestamp must include a timezone.")
        if value is not None and value <= datetime.now(timezone.utc):
            raise ValueError("Expiration timestamp must be in the future.")
        return value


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


class ShareDetailResponse(ShareResponse):
    """Document share metadata enriched with non-sensitive recipient identity."""

    recipient_email: EmailStr
    recipient_name: str
