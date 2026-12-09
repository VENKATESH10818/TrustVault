from dataclasses import dataclass
from datetime import datetime, timezone
import json
import uuid

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.exceptions import AuthorizationError
from app.core.security import compute_audit_hmac, constant_time_equals
from app.models.audit_log import AuditLog
from app.models.user import User, UserRole
from app.repositories.audit_repo import AuditRepository
from app.repositories.document_repo import DocumentRepository

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    checked_count: int
    first_invalid_id: uuid.UUID | None = None
    first_invalid_sequence: int | None = None
    reason: str | None = None


def _canonical_timestamp(dt: datetime) -> str:
    aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).isoformat(timespec="microseconds")


def compute_entry_hash(
    *,
    sequence_number: int,
    entry_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: uuid.UUID | None,
    document_id: uuid.UUID | None,
    outcome: str,
    ip_address: str | None,
    user_agent: str | None,
    metadata_json: dict,
    created_at: datetime,
    previous_hash: str,
) -> str:
    """Build deterministic canonical JSON and compute HMAC-SHA256."""
    payload = json.dumps(
        {
            "sequence_number": sequence_number,
            "id": str(entry_id),
            "actor_id": str(actor_id) if actor_id is not None else None,
            "action": action,
            "resource_type": resource_type,
            "resource_id": str(resource_id) if resource_id is not None else None,
            "document_id": str(document_id) if document_id is not None else None,
            "outcome": outcome,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "metadata_json": metadata_json,
            "created_at": _canonical_timestamp(created_at),
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return compute_audit_hmac(payload)


class AuditService:
    """Records and verifies tamper-evident, HMAC-SHA256 hash-chained audit entries."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._repo = AuditRepository(db)
        self._documents = DocumentRepository(db)
        self._ensure_sqlite_lock_cleanup_hooks()

    def _ensure_sqlite_lock_cleanup_hooks(self) -> None:
        if self._db.info.get("_audit_hooks_registered"):
            return
        self._db.info["_audit_hooks_registered"] = True

        @event.listens_for(self._db, "after_commit")
        def _release_on_commit(_session: Session) -> None:
            self._repo.release_sqlite_lock_if_held()

        @event.listens_for(self._db, "after_rollback")
        def _release_on_rollback(_session: Session) -> None:
            self._repo.release_sqlite_lock_if_held()

    def record(
        self,
        *,
        action: str,
        resource_type: str,
        outcome: str,
        actor_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        document_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict | None = None,
    ) -> AuditLog:
        resolved_doc_id = document_id
        if resolved_doc_id is None and resource_type == "document" and resource_id is not None:
            resolved_doc_id = resource_id

        clean_metadata = metadata or {}
        entry_id = uuid.uuid4()
        created_at = datetime.now(timezone.utc)

        self._repo.acquire_chain_lock()
        head = self._repo.get_latest_chain_head()
        if head is None:
            sequence_number = 1
            previous_hash = GENESIS_HASH
        else:
            sequence_number = head[0] + 1
            previous_hash = head[1]

        current_hash = compute_entry_hash(
            sequence_number=sequence_number,
            entry_id=entry_id,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            document_id=resolved_doc_id,
            outcome=outcome,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=clean_metadata,
            created_at=created_at,
            previous_hash=previous_hash,
        )

        return self._repo.create(
            entry_id=entry_id,
            sequence_number=sequence_number,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            document_id=resolved_doc_id,
            outcome=outcome,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=clean_metadata,
            previous_hash=previous_hash,
            current_hash=current_hash,
            created_at=created_at,
        )

    def verify_chain(self) -> AuditVerificationResult:
        """Verify sequence continuity, previous_hash linkage, and HMAC-SHA256 integrity."""
        entries = self._repo.list_all_ordered()
        expected_seq = 1
        expected_prev = GENESIS_HASH

        for entry in entries:
            if entry.sequence_number != expected_seq:
                return AuditVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    first_invalid_id=entry.id,
                    first_invalid_sequence=entry.sequence_number,
                    reason=f"Sequence gap or mismatch: expected {expected_seq}, got {entry.sequence_number}",
                )
            if not constant_time_equals(entry.previous_hash, expected_prev):
                return AuditVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    first_invalid_id=entry.id,
                    first_invalid_sequence=entry.sequence_number,
                    reason="Previous hash mismatch",
                )

            expected_hash = compute_entry_hash(
                sequence_number=entry.sequence_number,
                entry_id=entry.id,
                actor_id=entry.actor_id,
                action=entry.action,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                document_id=entry.document_id,
                outcome=entry.outcome,
                ip_address=entry.ip_address,
                user_agent=entry.user_agent,
                metadata_json=entry.metadata_json or {},
                created_at=entry.created_at,
                previous_hash=entry.previous_hash,
            )
            if not constant_time_equals(entry.current_hash, expected_hash):
                return AuditVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    first_invalid_id=entry.id,
                    first_invalid_sequence=entry.sequence_number,
                    reason="HMAC-SHA256 signature mismatch (record tampered)",
                )

            expected_seq += 1
            expected_prev = entry.current_hash

        return AuditVerificationResult(valid=True, checked_count=len(entries))

    def list_logs(
        self,
        *,
        viewer: User,
        action: str | None = None,
        document_id: uuid.UUID | None = None,
        actor_id: uuid.UUID | None = None,
        outcome: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditLog], int]:
        is_admin = viewer.role == UserRole.ADMIN
        if not is_admin:
            if document_id is not None:
                doc = self._documents.get_by_id_including_deleted(document_id)
                if doc is None or doc.owner_id != viewer.id:
                    raise AuthorizationError("You do not have permission to view audit logs for this document.")
            if actor_id is not None and actor_id != viewer.id and document_id is None:
                raise AuthorizationError("You cannot filter audit logs by another user across unrelated resources.")

        return self._repo.query_logs(
            is_admin=is_admin,
            viewer_user_id=viewer.id,
            action=action,
            document_id=document_id,
            actor_id=actor_id,
            outcome=outcome,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
            offset=offset,
        )
