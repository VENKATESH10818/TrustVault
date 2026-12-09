"""Phase 2: share_permission VIEW/DOWNLOAD and tamper-evident audit hash chain

Revision ID: 20261209_0003
Revises: 20261208_0002
Create Date: 2026-12-09 07:45:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "20261209_0003"
down_revision: Union[str, None] = "20261208_0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Migrate share_permission enum from ('read', 'write') to ('view', 'download')
    op.execute("CREATE TYPE share_permission_new AS ENUM ('view', 'download')")
    op.execute(
        """
        ALTER TABLE document_shares
        ALTER COLUMN permission TYPE share_permission_new
        USING (
            CASE permission::text
                WHEN 'read' THEN 'view'::share_permission_new
                WHEN 'write' THEN 'download'::share_permission_new
            END
        )
        """
    )
    op.execute("DROP TYPE share_permission")
    op.execute("ALTER TYPE share_permission_new RENAME TO share_permission")

    # 2. Extend audit_logs with hash-chain columns and document_id
    op.add_column("audit_logs", sa.Column("sequence_number", sa.BigInteger(), nullable=True))
    op.add_column(
        "audit_logs",
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column("audit_logs", sa.Column("previous_hash", sa.String(length=64), nullable=True))
    op.add_column("audit_logs", sa.Column("current_hash", sa.String(length=64), nullable=True))

    # Backfill any pre-existing Phase 1 rows deterministically if present
    op.execute(
        """
        WITH numbered AS (
            SELECT id, ROW_NUMBER() OVER (ORDER BY created_at ASC, id ASC) AS seq
            FROM audit_logs
        )
        UPDATE audit_logs a
        SET
            sequence_number = numbered.seq,
            document_id = CASE WHEN a.resource_type = 'document' THEN a.resource_id ELSE NULL END,
            previous_hash = REPEAT('0', 64),
            current_hash = encode(sha256((a.id::text || ':' || numbered.seq::text)::bytea), 'hex')
        FROM numbered
        WHERE a.id = numbered.id
        """
    )

    op.alter_column("audit_logs", "sequence_number", nullable=False)
    op.alter_column("audit_logs", "previous_hash", nullable=False)
    op.alter_column("audit_logs", "current_hash", nullable=False)

    op.create_foreign_key(
        "fk_audit_logs_document_id_documents",
        "audit_logs",
        "documents",
        ["document_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_audit_logs_sequence_number", "audit_logs", ["sequence_number"], unique=True)
    op.create_index("ix_audit_logs_document_id", "audit_logs", ["document_id"], unique=False)
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_unique_constraint("uq_audit_logs_current_hash", "audit_logs", ["current_hash"])

    # 3. Database-level immutability protection against UPDATE and DELETE on audit_logs
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_log_modification()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only: % is forbidden', TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_logs_immutable
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_log_modification();
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            REVOKE UPDATE, DELETE ON TABLE audit_logs FROM PUBLIC;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app') THEN
                REVOKE UPDATE, DELETE ON TABLE audit_logs FROM trustvault_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_log_modification()")

    op.drop_constraint("uq_audit_logs_current_hash", "audit_logs", type_="unique")
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
    op.drop_index("ix_audit_logs_document_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_sequence_number", table_name="audit_logs")
    op.drop_constraint("fk_audit_logs_document_id_documents", "audit_logs", type_="foreignkey")

    op.drop_column("audit_logs", "current_hash")
    op.drop_column("audit_logs", "previous_hash")
    op.drop_column("audit_logs", "document_id")
    op.drop_column("audit_logs", "sequence_number")

    op.execute("CREATE TYPE share_permission_old AS ENUM ('read', 'write')")
    op.execute(
        """
        ALTER TABLE document_shares
        ALTER COLUMN permission TYPE share_permission_old
        USING (
            CASE permission::text
                WHEN 'view' THEN 'read'::share_permission_old
                WHEN 'download' THEN 'write'::share_permission_old
            END
        )
        """
    )
    op.execute("DROP TYPE share_permission")
    op.execute("ALTER TYPE share_permission_old RENAME TO share_permission")
