"""Test setup: runs the real app against a separate PostgreSQL database.

Database: TEST_DATABASE_URL, or DATABASE_URL with the database name replaced by "rtk_test".
Tables are created from the models and wiped between tests.
"""
import os

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.cookies import CSRF_HEADER
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app import models as _models  # noqa: F401  (register models on Base.metadata)

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL") or make_url(settings.DATABASE_URL).set(
    database="rtk_test"
).render_as_string(hide_password=False)

engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
TestSession = async_sessionmaker(engine, expire_on_commit=False)


async def _override_get_db():
    async with TestSession() as session:
        yield session


@pytest.fixture(scope="session", autouse=True)
async def _schema():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture(autouse=True)
async def _clean_tables():
    yield
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE refresh_sessions, users RESTART IDENTITY CASCADE"))


@pytest.fixture
async def db():
    async with TestSession() as session:
        yield session


@pytest.fixture
async def client():
    app.dependency_overrides[get_db] = _override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost") as c:
        yield c
    app.dependency_overrides.clear()


USER = {"email": "alice@example.com", "full_name": "Alice", "password": "secret123"}


def csrf(client: AsyncClient) -> dict:
    """Header a real frontend would send (it reads the token from the X-CSRF-Token response header)."""
    return {CSRF_HEADER: client.cookies.get("csrf_token")}


@pytest.fixture
async def logged_in(client):
    r = await client.post("/auth/signup", json=USER)
    assert r.status_code == 201
    return client


def put_cookie(client: AsyncClient, name: str, value: str, path: str = "/") -> None:
    """Replace a cookie in the client's jar (same domain/path as the server set it) to simulate tampering."""
    domain = "localhost.local"
    for c in list(client.cookies.jar):
        if c.name == name:
            domain, path = c.domain, c.path
            client.cookies.jar.clear(c.domain, c.path, c.name)
    client.cookies.set(name, value, domain=domain, path=path)
