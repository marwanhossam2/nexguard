"""Pytest configuration for NexGuard backend tests."""

import os

# Disable cross-cutting middleware that expects the real PostgreSQL database.
# Individual tests enable and redirect these features explicitly.
os.environ.setdefault("AUDIT_LOG_ENABLED", "false")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401  (register all ORM models on Base.metadata)
from app.db.session import Base, get_db
from app.main import app


@pytest.fixture
def db_engine(tmp_path):
    """File-backed SQLite database so middleware and requests share state."""
    database_path = tmp_path / "nexguard-test.db"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def session_factory(db_engine):
    return sessionmaker(bind=db_engine, autocommit=False, autoflush=False)


@pytest.fixture
def db_session(session_factory):
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client(session_factory):
    """Test client whose database dependency points at the test database."""

    def override_get_db():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
