from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    """Audit log entry representation (no sensitive credentials or file contents)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sequence_number: int
    actor_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: uuid.UUID | None
    document_id: uuid.UUID | None
    outcome: str
    ip_address: str | None
    metadata_json: dict
    previous_hash: str
    current_hash: str
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Paginated audit log response."""

    items: list[AuditLogResponse]
    total: int
    limit: int
    offset: int


class AuditChainVerificationResponse(BaseModel):
    """Result of full HMAC-SHA256 audit hash-chain verification."""

    valid: bool
    checked_count: int
    first_invalid_id: uuid.UUID | None = None
    first_invalid_sequence: int | None = None
    reason: str | None = None
