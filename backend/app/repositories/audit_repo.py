from datetime import datetime, timezone
import threading
import uuid

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.document import Document

_SQLITE_CHAIN_LOCK = threading.Lock()
_PG_AUDIT_LOCK_ID = 74829104


class AuditRepository:
    """Append-only database operations for hash-chained AuditLog entries."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def acquire_chain_lock(self) -> None:
        """
        Serialize hash-chain writes across concurrent transactions.

        PostgreSQL uses a transaction-scoped advisory lock that automatically releases
        on COMMIT or ROLLBACK. SQLite falls back to a process-level lock.
        """
        dialect = self._db.bind.dialect.name if self._db.bind is not None else ""
        if dialect == "postgresql":
            self._db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _PG_AUDIT_LOCK_ID})
        else:
            _SQLITE_CHAIN_LOCK.acquire()
            self._db.info["_audit_sqlite_lock_held"] = True

    def release_sqlite_lock_if_held(self) -> None:
        if self._db.info.pop("_audit_sqlite_lock_held", False):
            if _SQLITE_CHAIN_LOCK.locked():
                _SQLITE_CHAIN_LOCK.release()

    def get_latest_chain_head(self) -> tuple[int, str] | None:
        stmt = (
            select(AuditLog.sequence_number, AuditLog.current_hash)
            .order_by(AuditLog.sequence_number.desc())
            .limit(1)
        )
        row = self._db.execute(stmt).first()
        if row is None:
            return None
        return int(row[0]), str(row[1])

    def create(
        self,
        *,
        entry_id: uuid.UUID,
        sequence_number: int,
        action: str,
        resource_type: str,
        outcome: str,
        previous_hash: str,
        current_hash: str,
        created_at: datetime,
        actor_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        document_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata_json: dict | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            id=entry_id,
            sequence_number=sequence_number,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            document_id=document_id,
            outcome=outcome,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=metadata_json or {},
            previous_hash=previous_hash,
            current_hash=current_hash,
            created_at=created_at,
        )
        self._db.add(entry)
        self._db.flush()
        return entry

    def list_all_ordered(self) -> list[AuditLog]:
        stmt = select(AuditLog).order_by(AuditLog.sequence_number.asc())
        return list(self._db.scalars(stmt).all())

    def query_logs(
        self,
        *,
        is_admin: bool,
        viewer_user_id: uuid.UUID,
        action: str | None = None,
        document_id: uuid.UUID | None = None,
        actor_id: uuid.UUID | None = None,
        outcome: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditLog], int]:
        stmt = select(AuditLog)
        count_stmt = select(func.count()).select_from(AuditLog)

        if not is_admin:
            owned_doc_ids = select(Document.id).where(Document.owner_id == viewer_user_id)
            access_filter = or_(
                AuditLog.document_id.in_(owned_doc_ids),
                AuditLog.actor_id == viewer_user_id,
            )
            stmt = stmt.where(access_filter)
            count_stmt = count_stmt.where(access_filter)

        if action is not None:
            stmt = stmt.where(AuditLog.action == action)
            count_stmt = count_stmt.where(AuditLog.action == action)
        if document_id is not None:
            stmt = stmt.where(AuditLog.document_id == document_id)
            count_stmt = count_stmt.where(AuditLog.document_id == document_id)
        if actor_id is not None:
            stmt = stmt.where(AuditLog.actor_id == actor_id)
            count_stmt = count_stmt.where(AuditLog.actor_id == actor_id)
        if outcome is not None:
            stmt = stmt.where(AuditLog.outcome == outcome)
            count_stmt = count_stmt.where(AuditLog.outcome == outcome)
        if start_date is not None:
            start_utc = start_date if start_date.tzinfo else start_date.replace(tzinfo=timezone.utc)
            stmt = stmt.where(AuditLog.created_at >= start_utc)
            count_stmt = count_stmt.where(AuditLog.created_at >= start_utc)
        if end_date is not None:
            end_utc = end_date if end_date.tzinfo else end_date.replace(tzinfo=timezone.utc)
            stmt = stmt.where(AuditLog.created_at <= end_utc)
            count_stmt = count_stmt.where(AuditLog.created_at <= end_utc)

        total = int(self._db.scalar(count_stmt) or 0)
        items = list(
            self._db.scalars(
                stmt.order_by(AuditLog.sequence_number.desc()).limit(limit).offset(offset)
            ).all()
        )
        return items, total
