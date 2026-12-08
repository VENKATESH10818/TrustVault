"""Add shared login rate-limit counters

Revision ID: 20261208_0002
Revises: 20261208_0001
Create Date: 2026-12-08 18:05:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261208_0002"
down_revision: Union[str, None] = "20261208_0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "login_rate_limits",
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("attempts > 0", name="ck_login_rate_limits_attempts_positive"),
        sa.PrimaryKeyConstraint("key_hash"),
    )
    op.create_index(
        "ix_login_rate_limits_expires_at",
        "login_rate_limits",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_login_rate_limits_expires_at", table_name="login_rate_limits")
    op.drop_table("login_rate_limits")
