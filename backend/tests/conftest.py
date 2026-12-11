from collections.abc import Generator
from pathlib import Path
from urllib.parse import urlparse

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings
from app.core.database import get_db
from app.dependencies.email import get_email_sender
from app.main import app
from app.models import Base
from app.routers.documents import get_storage_backend
from app.storage.local import LocalPrivateStorage

settings = get_settings()

if not settings.TEST_DATABASE_URL:
    raise RuntimeError("TEST_DATABASE_URL must be configured before running tests.")


class CapturingEmailSender:
    """Test-only sender that keeps verification tokens out of application responses."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    def ensure_configured(self) -> None:
        return None

    def send_verification_email(self, recipient: str, token: str) -> None:
        self.sent.append((recipient, token))

    @property
    def latest_token(self) -> str:
        return self.sent[-1][1]


def _assert_isolated_test_db(test_url: str, prod_url: str) -> None:
    if not test_url:
        raise RuntimeError("TEST_DATABASE_URL must be configured.")
    test_parsed = urlparse(test_url)
    prod_parsed = urlparse(prod_url)

    def identity(parsed):
        if parsed.scheme.startswith("sqlite"):
            return (parsed.scheme.split("+", 1)[0], parsed.path or parsed.netloc)
        return (
            parsed.scheme.split("+", 1)[0],
            (parsed.hostname or "").lower(),
            parsed.port or 5432,
            parsed.path,
        )

    test_identity = identity(test_parsed)
    if test_identity == identity(prod_parsed):
        raise RuntimeError("SAFETY GUARD: TEST_DATABASE_URL must NEVER match DATABASE_URL.")
    db_name = (test_parsed.path or test_parsed.netloc).strip("/").lower()
    if test_parsed.scheme.startswith("sqlite") and db_name in ("", ":memory:"):
        return
    if "test" not in db_name:
        raise RuntimeError(f"SAFETY GUARD: Test database '{db_name}' must contain 'test' in its name.")


_assert_isolated_test_db(settings.TEST_DATABASE_URL, settings.DATABASE_URL)
if not settings.TEST_DATABASE_URL.startswith("sqlite") and not settings.TEST_MIGRATION_DATABASE_URL:
    raise RuntimeError(
        "TEST_MIGRATION_DATABASE_URL must be configured for PostgreSQL tests."
    )

engine_options = {"pool_pre_ping": True, "future": True}
if settings.TEST_DATABASE_URL.startswith("sqlite"):
    engine_options["connect_args"] = {"check_same_thread": False}
    if ":memory:" in settings.TEST_DATABASE_URL:
        engine_options["poolclass"] = StaticPool

test_engine = create_engine(settings.TEST_DATABASE_URL, **engine_options)
test_migration_engine = (
    test_engine
    if settings.TEST_DATABASE_URL.startswith("sqlite")
    else create_engine(
        settings.TEST_MIGRATION_DATABASE_URL
        or settings.TEST_DATABASE_URL,
        pool_pre_ping=True,
        future=True,
    )
)

if settings.TEST_DATABASE_URL.startswith("sqlite"):
    @event.listens_for(test_engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

TestingSessionLocal = sessionmaker(bind=test_engine, autocommit=False, autoflush=False, expire_on_commit=False)


_SQLITE_AUDIT_TRIGGERS = (
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is forbidden');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is forbidden');
    END;
    """,
)


@pytest.fixture(scope="session", autouse=True)
def apply_test_migrations() -> Generator[None, None, None]:
    """Prepare schema in the isolated test database once per test session."""
    backend_dir = Path(__file__).resolve().parents[1]
    if settings.TEST_DATABASE_URL.startswith("sqlite"):
        Base.metadata.create_all(test_engine)
        with test_engine.begin() as conn:
            for trigger_sql in _SQLITE_AUDIT_TRIGGERS:
                conn.execute(text(trigger_sql))
    else:
        alembic_cfg = Config(str(backend_dir / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
        migration_url = settings.TEST_MIGRATION_DATABASE_URL or settings.TEST_DATABASE_URL
        alembic_cfg.set_main_option("sqlalchemy.url", migration_url.replace("%", "%%"))
        command.upgrade(alembic_cfg, "head")
    try:
        yield
    finally:
        if settings.TEST_DATABASE_URL.startswith("sqlite"):
            Base.metadata.drop_all(test_engine)
        test_migration_engine.dispose()
        test_engine.dispose()


def _clean_test_data() -> None:
    with test_migration_engine.begin() as conn:
        if settings.TEST_DATABASE_URL.startswith("sqlite"):
            conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update"))
            conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_delete"))
            for table in reversed(Base.metadata.sorted_tables):
                conn.execute(table.delete())
            for trigger_sql in _SQLITE_AUDIT_TRIGGERS:
                conn.execute(text(trigger_sql))
        else:
            conn.execute(
                text(
                    "TRUNCATE TABLE audit_logs, document_shares, documents, sessions, "
                    "login_rate_limits, users "
                    "RESTART IDENTITY CASCADE"
                )
            )


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide a clean isolated database session per test."""
    _clean_test_data()
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        _clean_test_data()


@pytest.fixture()
def migration_session() -> Generator[Session, None, None]:
    """Provide an isolated migration-role connection for privileged migration checks."""
    factory = sessionmaker(
        bind=test_migration_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    session = factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def private_storage(tmp_path: Path) -> LocalPrivateStorage:
    """Provide an isolated temporary private storage directory per test."""
    return LocalPrivateStorage(root_dir=tmp_path / "private_storage", max_size_bytes=1024 * 1024)


@pytest.fixture()
def client(db_session: Session, private_storage: LocalPrivateStorage) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test DB and storage."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    email_sender = CapturingEmailSender()
    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_storage_backend] = lambda: private_storage
    app.dependency_overrides[get_email_sender] = lambda: email_sender
    app.state.test_email_sender = email_sender

    with TestClient(app) as test_client:
        yield test_client

    app.state.test_email_sender = None
    app.dependency_overrides.clear()
