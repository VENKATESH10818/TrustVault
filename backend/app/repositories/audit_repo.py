import uuid

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


class AuditRepository:
    """Append-only database operations for AuditLog entries."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def create(
        self,
        action: str,
        resource_type: str,
        outcome: str,
        actor_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata_json: dict | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=metadata_json or {},
        )
        self._db.add(entry)
        self._db.flush()
        return entry
