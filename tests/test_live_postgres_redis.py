from __future__ import annotations

import asyncio
import os

import httpx
import pytest
import respx
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import Base
from app.schemas import IOCIngestItem
from app.services.dedup import RedisDeduplicator
from app.services.feeds.manager import run_feed_ingestion
from app.services.repository import IOCRepository


async def _connect_live_services() -> tuple[str, str]:
    pg_url = os.getenv(
        "POSTGRES_TEST_URL",
        "postgresql+asyncpg://ioc_user:ioc_pass@localhost:5433/ioc_engine",
    )
    redis_url = os.getenv("REDIS_TEST_URL", "redis://localhost:6380/0")

    engine = create_async_engine(pg_url, echo=False)
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        pytest.skip(f"Live PostgreSQL unavailable ({exc}); skipping live integration test")
    await engine.dispose()

    redis = Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=1.5)
    try:
        await redis.ping()
    except Exception as exc:
        await redis.aclose()
        pytest.skip(f"Live Redis unavailable ({exc}); skipping live integration test")
    await redis.aclose()
    return pg_url, redis_url


@pytest.mark.asyncio
async def test_live_postgres_redis_concurrent_dedup_recovery_and_persistence() -> None:
    pg_url, redis_url = await _connect_live_services()
    engine = create_async_engine(pg_url, echo=False)
    redis = Redis.from_url(redis_url, decode_responses=True)

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
        dedup = RedisDeduplicator(redis)

        # 1. Concurrent insertion against real PostgreSQL
        async def _worker(src: str) -> None:
            async with factory() as session:
                repo = IOCRepository(session=session, dedup=dedup)
                await repo.upsert_ioc(IOCIngestItem(raw_value="1.1.1.1", source_name=src))
                await session.commit()

        await asyncio.gather(_worker("live_src_a"), _worker("live_src_b"))

        # 2. Verify multi-source attribution
        async with factory() as session:
            repo = IOCRepository(session=session, dedup=dedup)
            items, total, _ = await repo.search_iocs(q="1.1.1.1")
            assert total == 1
            assert {s.source_name for s in items[0].sources} == {"live_src_a", "live_src_b"}

        # 3. Verify Redis-unavailable fallback against real PostgreSQL
        broken_redis = Redis.from_url("redis://127.0.0.1:6399/0", socket_connect_timeout=0.5)
        async with factory() as session:
            repo = IOCRepository(session=session, dedup=RedisDeduplicator(broken_redis))
            outcome = await repo.upsert_ioc(
                IOCIngestItem(raw_value="1.1.1.1", source_name="live_src_a")
            )
            await session.commit()
            assert outcome is not None and outcome.deduplicated is True
        await broken_redis.aclose()

        # 4. Verify failed feed ingestion transaction recovery (run recorded as failed, not running)
        async with factory() as session:
            with respx.mock:
                respx.get("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json").mock(
                    return_value=httpx.Response(404)
                )
                runs = await run_feed_ingestion(
                    session=session, dedup=dedup, sources=["feodo_tracker"], max_records=5
                )
                assert len(runs) == 1
                assert runs[0].status == "failed"

        # 5. Simulate connection reset / restart persistence check
        await engine.dispose()
        reconnected = create_async_engine(pg_url, echo=False)
        async with reconnected.connect() as conn:
            count = (
                await conn.execute(
                    text("SELECT COUNT(*) FROM iocs WHERE value = '1.1.1.1'")
                )
            ).scalar_one()
            assert count == 1
        await reconnected.dispose()
    finally:
        await redis.aclose()
        await engine.dispose()
