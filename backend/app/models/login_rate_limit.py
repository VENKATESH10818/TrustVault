from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class LoginRateLimit(Base):
    """Shared, expiring login attempt counters keyed by a secret digest."""

    __tablename__ = "login_rate_limits"
    __table_args__ = (
        CheckConstraint("attempts > 0", name="ck_login_rate_limits_attempts_positive"),
        Index("ix_login_rate_limits_expires_at", "expires_at"),
    )

    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
