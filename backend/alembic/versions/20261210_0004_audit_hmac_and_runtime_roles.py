"""Reseal historical audit records with the runtime HMAC chain and least-privilege grants.

Revision ID: 20261210_0004
Revises: 20261209_0003
"""
import hmac
from typing import Sequence, Union
from urllib.parse import urlparse

from alembic import op
import sqlalchemy as sa

from app.core.config import get_settings
from app.services.audit_service import GENESIS_HASH, compute_entry_hash

revision: str = "20261210_0004"
down_revision: Union[str, None] = "20261209_0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _role_for_current_database(connection: sa.Connection) -> tuple[str, str]:
    settings = get_settings()
    database_name, migration_role = connection.execute(
        sa.text("SELECT current_database(), current_user")
    ).one()
    candidates = (
        settings.DATABASE_URL,
        settings.TEST_DATABASE_URL,
    )
    matching_roles = {
        urlparse(url).username
        for url in candidates
        if url
        and urlparse(url).path.lstrip("/") == database_name
    }
    if len(matching_roles) != 1 or None in matching_roles:
        raise RuntimeError(
            f"Could not identify one runtime role for database {database_name!r}; "
            "configure DATABASE_URL and TEST_DATABASE_URL with distinct database targets."
        )
    runtime_role = next(iter(matching_roles))
    if runtime_role == migration_role:
        raise RuntimeError("The runtime database role must differ from the migration role.")
    return str(database_name), str(runtime_role)


def upgrade() -> None:
    connection = op.get_bind()
    database_name, runtime_role = _role_for_current_database(connection)
    owner = connection.execute(
        sa.text(
            """
            SELECT pg_get_userbyid(c.relowner)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = 'audit_logs'
            """
        )
    ).scalar_one_or_none()
    current_role = connection.execute(sa.text("SELECT current_user")).scalar_one()
    if owner != current_role:
        raise RuntimeError(
            "The migration role must own public.audit_logs before this revision. "
            "A database administrator must transfer schema ownership before upgrading."
        )
    schema_owner = connection.execute(
        sa.text(
            "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'"
        )
    ).scalar_one()
    migration_is_superuser = connection.execute(
        sa.text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
    ).scalar_one()
    runtime_privileges = connection.execute(
        sa.text(
            """
            SELECT r.rolsuper, r.rolcreatedb, r.rolcreaterole,
                   pg_has_role(r.oid, owner_role.oid, 'MEMBER')
            FROM pg_roles r
            JOIN pg_roles owner_role ON owner_role.rolname = :owner
            WHERE r.rolname = :runtime_role
            """
        ),
        {"owner": current_role, "runtime_role": runtime_role},
    ).one_or_none()
    non_migration_owned_tables = connection.execute(
        sa.text(
            """
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relkind IN ('r', 'p', 'S', 'v', 'm')
              AND pg_get_userbyid(c.relowner) <> :migration_role
            """
        ),
        {"migration_role": current_role},
    ).scalar_one()
    trigger_function_owner = connection.execute(
        sa.text(
            """
            SELECT pg_get_userbyid(p.proowner)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public'
              AND p.proname = 'prevent_audit_log_modification'
            """
        )
    ).scalar_one_or_none()
    if (
        schema_owner != current_role
        or runtime_privileges is None
        or migration_is_superuser
        or non_migration_owned_tables
        or trigger_function_owner != current_role
    ):
        raise RuntimeError(
            "The non-superuser migration role must own public and all public tables, "
            "and the runtime role must exist."
        )
    if any(runtime_privileges):
        raise RuntimeError(
            "The runtime role must not be privileged or a member of the migration role."
        )

    secret = get_settings().AUDIT_HMAC_SECRET
    normalized_secret = secret.lower().replace("_", "-")
    if (
        len(secret.encode("utf-8")) < 32
        or "change-me" in normalized_secret
        or normalized_secret.startswith("dev-only-")
    ):
        raise RuntimeError("AUDIT_HMAC_SECRET must be a stable, non-placeholder secret of at least 32 bytes.")

    op.execute("ALTER TABLE public.audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
    connection.execute(sa.text("UPDATE public.audit_logs SET sequence_number = -sequence_number"))
    rows = connection.execute(
        sa.text(
            """
            SELECT id, actor_id, action, resource_type, resource_id, document_id,
                   outcome, ip_address, user_agent, metadata_json, created_at
            FROM public.audit_logs
            ORDER BY created_at ASC, id ASC
            """
        )
    ).mappings().all()

    previous_hash = GENESIS_HASH
    for sequence_number, row in enumerate(rows, start=1):
        record = dict(row)
        if record["document_id"] is None and record["resource_type"] == "document":
            record["document_id"] = record["resource_id"]
        record["metadata_json"] = record["metadata_json"] or {}
        current_hash = compute_entry_hash(
            sequence_number=sequence_number,
            entry_id=record["id"],
            actor_id=record["actor_id"],
            action=record["action"],
            resource_type=record["resource_type"],
            resource_id=record["resource_id"],
            document_id=record["document_id"],
            outcome=record["outcome"],
            ip_address=record["ip_address"],
            user_agent=record["user_agent"],
            metadata_json=record["metadata_json"],
            created_at=record["created_at"],
            previous_hash=previous_hash,
        )
        connection.execute(
            sa.text(
                """
                UPDATE public.audit_logs
                SET sequence_number = :sequence_number,
                    document_id = :document_id,
                    previous_hash = :previous_hash,
                    current_hash = :current_hash
                WHERE id = :id
                """
            ),
            {
                "sequence_number": sequence_number,
                "document_id": record["document_id"],
                "previous_hash": previous_hash,
                "current_hash": current_hash,
                "id": record["id"],
            },
        )
        previous_hash = current_hash

    op.execute("ALTER TABLE public.audit_logs ENABLE TRIGGER trg_audit_logs_immutable")

    # Fail the migration rather than leaving a partially trusted or misconfigured audit chain.
    verified_rows = connection.execute(
        sa.text(
            """
            SELECT sequence_number, id, actor_id, action, resource_type, resource_id,
                   document_id, outcome, ip_address, user_agent, metadata_json,
                   created_at, previous_hash, current_hash
            FROM public.audit_logs
            ORDER BY sequence_number ASC
            """
        )
    ).mappings().all()
    expected_previous = GENESIS_HASH
    if len(verified_rows) != len(rows):
        raise RuntimeError("Audit chain row count changed while sealing historical records.")
    for expected_sequence, row in enumerate(verified_rows, start=1):
        expected_hash = compute_entry_hash(
            sequence_number=row["sequence_number"],
            entry_id=row["id"],
            actor_id=row["actor_id"],
            action=row["action"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            document_id=row["document_id"],
            outcome=row["outcome"],
            ip_address=row["ip_address"],
            user_agent=row["user_agent"],
            metadata_json=row["metadata_json"] or {},
            created_at=row["created_at"],
            previous_hash=row["previous_hash"],
        )
        if (
            row["sequence_number"] != expected_sequence
            or row["previous_hash"] != expected_previous
            or not hmac.compare_digest(row["current_hash"], expected_hash)
        ):
            raise RuntimeError("Historical audit HMAC chain verification failed during migration.")
        expected_previous = row["current_hash"]

    quoted_role = connection.dialect.identifier_preparer.quote(runtime_role)
    op.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    op.execute("REVOKE CREATE ON SCHEMA public FROM " + quoted_role)
    op.execute("GRANT USAGE ON SCHEMA public TO " + quoted_role)
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "
        + quoted_role
    )
    op.execute(
        "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "
        + quoted_role
    )
    op.execute("REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC")
    op.execute("REVOKE ALL ON TABLE public.audit_logs FROM " + quoted_role)
    op.execute(
        "GRANT SELECT, INSERT ON TABLE public.audit_logs TO " + quoted_role
    )
    op.execute("REVOKE ALL ON TABLE public.alembic_version FROM " + quoted_role)
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT "
        "SELECT, INSERT, UPDATE, DELETE ON TABLES TO "
        + quoted_role
    )
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT "
        "USAGE, SELECT ON SEQUENCES TO "
        + quoted_role
    )


def downgrade() -> None:
    # The historical hashes cannot be safely reverted to the prior unlinked SHA-256 values.
    pass
