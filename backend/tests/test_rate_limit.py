from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time
import uuid
from unittest.mock import Mock

from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import RateLimitBackendUnavailableError, RateLimitError
from app.core.rate_limit import DatabaseRateLimiter
from app.core.security import hash_session_token
from app.models import Base, LoginRateLimit


def test_independent_limiter_instances_share_database_counters(db_session: Session) -> None:
    first_worker = DatabaseRateLimiter(max_attempts=2, window_seconds=30)
    second_worker = DatabaseRateLimiter(max_attempts=2, window_seconds=30)

    first_worker.check_and_record(db_session, "ip:192.0.2.10")
    second_worker.check_and_record(db_session, "ip:192.0.2.10")

    try:
        first_worker.check_and_record(db_session, "ip:192.0.2.10")
    except RateLimitError as exc:
        assert exc.retry_after >= 1
    else:
        raise AssertionError("A different limiter instance must observe the shared limit.")


def test_concurrent_attempts_are_atomically_limited_across_workers(
    db_session: Session,
    tmp_path: Path,
) -> None:
    engine = db_session.get_bind()
    cleanup_engine = None
    if engine.dialect.name == "sqlite" and engine.url.database != ":memory:":
        cleanup_engine = engine
    elif engine.dialect.name == "sqlite":
        cleanup_engine = create_engine(
            f"sqlite+pysqlite:///{tmp_path / 'shared-rate-limit.sqlite'}",
            connect_args={"check_same_thread": False, "timeout": 30},
        )
        Base.metadata.create_all(cleanup_engine)

    if cleanup_engine is not None:
        engine = cleanup_engine
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    limiters = [
        DatabaseRateLimiter(max_attempts=5, window_seconds=30),
        DatabaseRateLimiter(max_attempts=5, window_seconds=30),
    ]
    key = f"acct:parallel:{uuid.uuid4()}"
    key_hash = hash_session_token(f"login:{key}")

    def attempt(number: int) -> bool:
        with sessions() as session:
            try:
                limiters[number % len(limiters)].check_and_record(session, key)
                return True
            except RateLimitError:
                return False

    try:
        with ThreadPoolExecutor(max_workers=12) as executor:
            results = list(executor.map(attempt, range(32)))
        assert sum(results) == 5
        with sessions() as session:
            counter = session.scalar(
                select(LoginRateLimit.attempts).where(LoginRateLimit.key_hash == key_hash)
            )
            assert counter == 32
            session.execute(delete(LoginRateLimit).where(LoginRateLimit.key_hash == key_hash))
            session.commit()
    finally:
        if cleanup_engine is not None and cleanup_engine is not db_session.get_bind():
            cleanup_engine.dispose()


def test_expired_counter_starts_a_new_window(db_session: Session) -> None:
    limiter = DatabaseRateLimiter(max_attempts=1, window_seconds=1)
    limiter.check_and_record(db_session, "acct:window")

    try:
        limiter.check_and_record(db_session, "acct:window")
    except RateLimitError as exc:
        assert exc.retry_after == 1
    else:
        raise AssertionError("The second attempt must exceed the configured limit.")

    time.sleep(1.05)
    limiter.check_and_record(db_session, "acct:window")
    assert db_session.scalar(select(func.max(LoginRateLimit.attempts))) == 1


def test_rate_limit_backend_failure_fails_closed() -> None:
    limiter = DatabaseRateLimiter(max_attempts=5, window_seconds=60)
    database = Mock()
    database.get_bind.return_value.dialect.name = "postgresql"
    database.execute.side_effect = OperationalError("statement", {}, RuntimeError("offline"))

    try:
        limiter.check_and_record(database, "ip:192.0.2.20")
    except RateLimitBackendUnavailableError:
        database.rollback.assert_called_once()
    else:
        raise AssertionError("Unavailable shared rate limiting must fail closed.")
