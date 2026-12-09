from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator


class DocumentResponse(BaseModel):
    """Document metadata representation (never exposes internal storage_key)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    title: str = Field(max_length=255)
    original_filename: str = Field(max_length=255)
    content_type: str
    size_bytes: int
    sha256_checksum: str
    created_at: datetime
    updated_at: datetime


class DocumentUpdateRequest(BaseModel):
    """Owner-only metadata update request."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=255)

    @field_validator("title")
    @classmethod
    def normalize_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Document title must not be blank.")
        return cleaned


class DocumentDetailResponse(DocumentResponse):
    """Document metadata including the caller's effective permission."""

    effective_permission: str
    owner_email: str | None = None
    owner_name: str | None = None


class OwnedDocumentItemResponse(DocumentResponse):
    """Owned document summary with sharing status."""

    effective_permission: str = "owner"
    active_share_count: int
    is_shared: bool


class SharedDocumentItemResponse(DocumentResponse):
    """Document shared with the authenticated user."""

    permission: str
    share_id: uuid.UUID
    shared_at: datetime
    expires_at: datetime | None
    owner_email: str
    owner_name: str
