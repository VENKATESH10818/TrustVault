from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict, Field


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
