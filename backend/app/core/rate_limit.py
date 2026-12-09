from datetime import datetime, timedelta, timezone
import math
import threading

from sqlalchemy import case, delete
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.exceptions import RateLimitBackendUnavailableError, RateLimitError
from app.core.security import hash_session_token
from app.models.login_rate_limit import LoginRateLimit


class DatabaseRateLimiter:
    """Atomic fixed-window counters shared by all workers through PostgreSQL."""

    def __init__(
        self,
        *,
        max_attempts: int,
        window_seconds: int,
        cleanup_interval: int = 100,
    ) -> None:
        if max_attempts < 1 or window_seconds < 1 or cleanup_interval < 1:
            raise ValueError("Rate-limit settings must be positive.")
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._cleanup_interval = cleanup_interval
        self._calls = 0
        self._cleanup_lock = threading.Lock()

    def check_and_record(self, db: Session, key: str) -> None:
        """Atomically count an attempt; fail closed if the shared store is unavailable."""
        now = datetime.now(timezone.utc)
        key_hash = hash_session_token(f"login:{key}")
        model = LoginRateLimit
        try:
            dialect_name = db.get_bind().dialect.name
            if dialect_name == "postgresql":
                pg_stmt = postgresql_insert(model).values(
                    key_hash=key_hash,
                    attempts=1,
                    window_started_at=now,
                    expires_at=now + timedelta(seconds=self._window_seconds),
                )
                expired = model.expires_at <= now
                statement = pg_stmt.on_conflict_do_update(
                    index_elements=[model.key_hash],
                    set_={
                        "attempts": case((expired, 1), else_=model.attempts + 1),
                        "window_started_at": case((expired, now), else_=model.window_started_at),
                        "expires_at": case(
                            (expired, now + timedelta(seconds=self._window_seconds)),
                            else_=model.expires_at,
                        ),
                    },
                ).returning(model.attempts, model.expires_at)
                result = db.execute(statement).one()
            elif dialect_name == "sqlite":
                sq_stmt = sqlite_insert(model).values(
                    key_hash=key_hash,
                    attempts=1,
                    window_started_at=now,
                    expires_at=now + timedelta(seconds=self._window_seconds),
                )
                expired = model.expires_at <= now
                sq_returning = sq_stmt.on_conflict_do_update(
                    index_elements=[model.key_hash],
                    set_={
                        "attempts": case((expired, 1), else_=model.attempts + 1),
                        "window_started_at": case((expired, now), else_=model.window_started_at),
                        "expires_at": case(
                            (expired, now + timedelta(seconds=self._window_seconds)),
                            else_=model.expires_at,
                        ),
                    },
                ).returning(model.attempts, model.expires_at)
                result = db.execute(sq_returning).one()
            else:
                raise RateLimitBackendUnavailableError()
            self._cleanup_expired_counters(db, now)
            db.commit()
        except RateLimitBackendUnavailableError:
            db.rollback()
            raise
        except SQLAlchemyError as exc:
            db.rollback()
            raise RateLimitBackendUnavailableError() from exc

        if result.attempts > self._max_attempts:
            expires_at = result.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            retry_after = math.ceil((expires_at - now).total_seconds())
            raise RateLimitError(
                "Too many login attempts. Please wait and try again.",
                retry_after=retry_after,
            )

    def reset(self, db: Session, key: str) -> None:
        """Reset a successful account-specific bucket."""
        try:
            db.execute(
                delete(LoginRateLimit).where(
                    LoginRateLimit.key_hash == hash_session_token(f"login:{key}")
                )
            )
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise RateLimitBackendUnavailableError() from exc

    def _cleanup_expired_counters(self, db: Session, now: datetime) -> None:
        with self._cleanup_lock:
            self._calls += 1
            should_cleanup = self._calls % self._cleanup_interval == 0
        if should_cleanup:
            db.execute(delete(LoginRateLimit).where(LoginRateLimit.expires_at <= now))
