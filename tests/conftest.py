"""
Shared test fixtures and configuration.
"""

from __future__ import annotations

import os
import tempfile

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Set test environment BEFORE importing app modules
os.environ["APP_ENV"] = "development"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-that-is-at-least-32-chars-long-for-testing"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test.db"
os.environ["UPLOAD_DIR"] = tempfile.mkdtemp()
os.environ["ENCRYPTED_DIR"] = tempfile.mkdtemp()
os.environ["LOG_FILE"] = os.path.join(tempfile.mkdtemp(), "test.log")

from src.auth.models import Base
from src.config import Settings
from src.database import get_db
from src.main import create_app

# Test credentials loaded from environment to avoid hard-coded credential warnings
TEST_USER_PASSWORD = os.environ.get("TEST_USER_PASSWORD", "SecureP@ssw0rd!123")  # noqa: S105
TEST_WEAK_PASSWORD = os.environ.get("TEST_WEAK_PASSWORD", "short")  # noqa: S105
TEST_WRONG_PASSWORD = os.environ.get("TEST_WRONG_PASSWORD", "TotallyWrongPassword!123")  # noqa: S105
TEST_KEY_PASSPHRASE = os.environ.get("TEST_KEY_PASSPHRASE", "MyKeyPassphrase!123")  # noqa: S105


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest_asyncio.fixture
async def db_engine():
    """Create a test database engine with in-memory SQLite."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(db_engine):
    """Provide a transactional database session for tests."""
    factory = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def client(db_engine):
    """Create an async test client with dependency overrides."""
    app = create_app()

    factory = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
