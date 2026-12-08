from collections.abc import Generator
from pathlib import Path
from urllib.parse import urlparse

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.database import get_db
from app.main import app
from app.routers.documents import get_storage_backend
from app.services.auth_service import login_rate_limiter
from app.storage.local import LocalPrivateStorage

settings = get_settings()


def _assert_isolated_test_db(test_url: str, prod_url: str) -> None:
    if not test_url:
        raise RuntimeError("TEST_DATABASE_URL must be configured.")
    if test_url == prod_url:
        raise RuntimeError("SAFETY GUARD: TEST_DATABASE_URL must NEVER match DATABASE_URL.")
    db_name = urlparse(test_url).path.lstrip("/")
    if "test" not in db_name.lower():
        raise RuntimeError(f"SAFETY GUARD: Test database '{db_name}' must contain 'test' in its name.")


_assert_isolated_test_db(settings.TEST_DATABASE_URL, settings.DATABASE_URL)

test_engine = create_engine(settings.TEST_DATABASE_URL, pool_pre_ping=True, future=True)
TestingSessionLocal = sessionmaker(bind=test_engine, autocommit=False, autoflush=False, expire_on_commit=False)


@pytest.fixture(scope="session", autouse=True)
def apply_test_migrations() -> Generator[None, None, None]:
    """Run Alembic migrations on the isolated test database once per test session."""
    alembic_cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.TEST_DATABASE_URL)
    command.upgrade(alembic_cfg, "head")
    yield
    test_engine.dispose()


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide a clean PostgreSQL session per test, truncating tables before each test."""
    with test_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE audit_logs, document_shares, documents, sessions, users "
                "RESTART IDENTITY CASCADE"
            )
        )
    login_rate_limiter.clear_all()

    session = TestingSessionLocal()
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

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_storage_backend] = lambda: private_storage

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
