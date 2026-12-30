from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.db import Base, override_db_for_tests
from app.main import app


class FakeRedis:
    """In-memory async Redis stub for unit/integration tests."""

    def __init__(self, fail_mode: bool = False) -> None:
        self.store: dict[str, str] = {}
        self.fail_mode = fail_mode

    async def ping(self) -> bool:
        if self.fail_mode:
            raise OSError("Redis down")
        return True

    async def exists(self, key: str) -> int:
        if self.fail_mode:
            raise OSError("Redis down")
        return 1 if key in self.store else 0

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,  # noqa: ARG002
        nx: bool = False,
    ) -> bool | None:
        if self.fail_mode:
            raise OSError("Redis down")
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    async def incr(self, key: str) -> int:
        if self.fail_mode:
            raise OSError("Redis down")
        val = int(self.store.get(key, "0")) + 1
        self.store[key] = str(val)
        return val

    async def expire(self, key: str, seconds: int) -> bool:  # noqa: ARG002
        if self.fail_mode:
            raise OSError("Redis down")
        return True

    async def ttl(self, key: str) -> int:  # noqa: ARG002
        if self.fail_mode:
            raise OSError("Redis down")
        return 60

    async def aclose(self) -> None:
        return None


@pytest.fixture
async def test_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
def fake_redis() -> FakeRedis:
    return FakeRedis()


@pytest.fixture
async def api_client(
    test_engine: AsyncEngine, fake_redis: FakeRedis
) -> AsyncIterator[AsyncClient]:
    override_db_for_tests(test_engine, fake_redis)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
