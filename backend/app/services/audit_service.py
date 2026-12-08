import uuid

from sqlalchemy.orm import Session

from app.repositories.audit_repo import AuditRepository


class AuditService:
    """Records security-relevant events in the audit_logs table."""

    def __init__(self, db: Session) -> None:
        self._repo = AuditRepository(db)

    def record(
        self,
        *,
        action: str,
        resource_type: str,
        outcome: str,
        actor_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict | None = None,
    ) -> None:
        self._repo.create(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=metadata,
        )
