from datetime import datetime
import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.dependencies.auth import get_current_user, require_admin
from app.models.user import User
from app.schemas.audit import (
    AuditChainVerificationResponse,
    AuditLogListResponse,
    AuditLogResponse,
)
from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    action: str | None = Query(default=None, max_length=100),
    document_id: uuid.UUID | None = Query(default=None),
    actor_id: uuid.UUID | None = Query(default=None),
    outcome: str | None = Query(default=None, max_length=20),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """
    List audit log entries with pagination and filtering.

    Owners can read entries related to their own documents (and their own auth events);
    administrators can read all entries. No update or delete endpoints exist.
    """
    items, total = AuditService(db).list_logs(
        viewer=current_user,
        action=action,
        document_id=document_id,
        actor_id=actor_id,
        outcome=outcome,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
    )
    return AuditLogListResponse(
        items=[AuditLogResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/verify", response_model=AuditChainVerificationResponse)
def verify_audit_chain(
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AuditChainVerificationResponse:
    """Verify the entire HMAC-SHA256 audit hash chain (administrator only)."""
    result = AuditService(db).verify_chain()
    return AuditChainVerificationResponse(
        valid=result.valid,
        checked_count=result.checked_count,
        first_invalid_id=result.first_invalid_id,
        first_invalid_sequence=result.first_invalid_sequence,
        reason=result.reason,
    )
