from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine

from app.db import override_db_for_tests
from app.main import app
from tests.conftest import FakeRedis


@pytest.mark.asyncio
async def test_health_endpoint(api_client: AsyncClient) -> None:
    resp = await api_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["postgres"] == "ok"
    assert data["redis"] == "ok"


@pytest.mark.asyncio
async def test_manual_ingest_dedup_and_multi_source(
    api_client: AsyncClient, fake_redis: FakeRedis
) -> None:
    # 1. Initial ingest from source A
    resp1 = await api_client.post(
        "/api/v1/iocs",
        json={
            "items": [
                {
                    "raw_value": "185[.]220[.]101[.]1",
                    "source_name": "feodo_tracker",
                    "confidence": 90,
                    "tags": ["c2", "botnet"],
                },
                {
                    "raw_value": "192.168.1.10",  # private IP -> malformed/disallowed
                    "source_name": "feodo_tracker",
                },
            ]
        },
    )
    assert resp1.status_code == 201
    b1 = resp1.json()
    assert b1["created"] == 1
    assert b1["malformed"] == 1
    assert len([k for k in fake_redis.store if k.startswith("ioc:dedup:")]) == 1

    # 2. Duplicate from SAME source A -> deduplicated, observation_count increments
    resp2 = await api_client.post(
        "/api/v1/iocs",
        json={
            "items": [
                {
                    "raw_value": "185.220.101.1",
                    "source_name": "feodo_tracker",
                    "confidence": 90,
                }
            ]
        },
    )
    assert resp2.status_code == 201
    b2 = resp2.json()
    assert b2["created"] == 0
    assert b2["deduplicated"] == 1
    assert b2["items"][0]["observation_count"] == 2
    assert len(b2["items"][0]["sources"]) == 1

    # 3. Same IP from DIFFERENT source B -> NOT lost; source attribution preserved & score increases
    resp3 = await api_client.post(
        "/api/v1/iocs",
        json={
            "items": [
                {
                    "raw_value": "185.220.101.1",
                    "source_name": "emerging_threats",
                    "confidence": 85,
                    "tags": ["compromised"],
                }
            ]
        },
    )
    assert resp3.status_code == 201
    b3 = resp3.json()
    assert b3["created"] == 0
    assert b3["deduplicated"] == 0
    ioc_item = b3["items"][0]
    assert ioc_item["observation_count"] == 3
    source_names = {s["source_name"] for s in ioc_item["sources"]}
    assert source_names == {"feodo_tracker", "emerging_threats"}
    assert ioc_item["threat_score"] > b1["items"][0]["threat_score"]


@pytest.mark.asyncio
async def test_search_pagination_extract_and_stats(api_client: AsyncClient) -> None:
    extract_resp = await api_client.post(
        "/api/v1/iocs/extract",
        json={
            "text": "Alert: hxxps://bad[.]example[.]xyz/a.exe and 45.155.205.91 and CVE-2024-3094",
            "ingest": True,
            "source_name": "manual_extract",
            "tags": ["triage"],
        },
    )
    assert extract_resp.status_code == 200
    edata = extract_resp.json()
    assert edata["extracted_count"] == 3
    assert edata["ingested"]["created"] == 3

    # Search with pagination
    search_resp = await api_client.get("/api/v1/iocs?page=1&page_size=2&sort_by=threat_score")
    assert search_resp.status_code == 200
    sdata = search_resp.json()
    assert sdata["total"] == 3
    assert len(sdata["items"]) == 2
    assert sdata["total_pages"] == 2

    # Filter by type
    cve_resp = await api_client.get("/api/v1/iocs?ioc_type=cve")
    assert cve_resp.status_code == 200
    assert cve_resp.json()["total"] == 1
    assert cve_resp.json()["items"][0]["value"] == "CVE-2024-3094"

    # Stats endpoint
    stats_resp = await api_client.get("/api/v1/stats")
    assert stats_resp.status_code == 200
    assert stats_resp.json()["total_iocs"] == 3


@pytest.mark.asyncio
async def test_redis_failure_falls_back_safely_to_db(
    test_engine: AsyncEngine, fake_redis: FakeRedis
) -> None:
    fake_redis.fail_mode = True
    override_db_for_tests(test_engine, fake_redis)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        r1 = await client.post(
            "/api/v1/iocs",
            json={"items": [{"raw_value": "91.199.212.52", "source_name": "manual"}]},
        )
        r2 = await client.post(
            "/api/v1/iocs",
            json={"items": [{"raw_value": "91.199.212.52", "source_name": "manual"}]},
        )
        assert r1.status_code == 201 and r1.json()["created"] == 1
        assert r2.status_code == 201 and r2.json()["deduplicated"] == 1


@pytest.mark.asyncio
async def test_security_controls_and_concurrent_ingest(
    api_client: AsyncClient, test_engine: AsyncEngine, fake_redis: FakeRedis
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.schemas import IOCIngestItem
    from app.services.dedup import RedisDeduplicator
    from app.services.repository import IOCRepository

    # 1. URL credentials stripped from both normalized value and raw_indicator
    resp = await api_client.post(
        "/api/v1/iocs",
        json={
            "items": [
                {
                    "raw_value": "https://admin:topsecret@malicious.example.com/drop",
                    "source_name": "Manual_Feed",
                }
            ]
        },
    )
    assert resp.status_code == 201
    ioc = resp.json()["items"][0]
    assert "topsecret" not in ioc["value"]
    assert "topsecret" not in ioc["sources"][0]["raw_indicator"]
    assert ioc["sources"][0]["source_name"] == "manual_feed"

    # 2. ILIKE wildcard '%' must not match unrelated records
    wild_resp = await api_client.get("/api/v1/iocs?q=%25")
    assert wild_resp.status_code == 200
    assert wild_resp.json()["total"] == 0

    # 3. Invalid severity returns 422
    bad_sev = await api_client.get("/api/v1/iocs?severity=extreme")
    assert bad_sev.status_code == 422

    # 4. Concurrent upsert recovery when IntegrityError occurs on duplicate INSERT
    factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as s1:
        r1 = IOCRepository(session=s1, dedup=RedisDeduplicator(fake_redis))
        await r1.upsert_ioc(IOCIngestItem(raw_value="8.8.4.4", source_name="source_a"))
        await s1.commit()

    # Simulate a second worker whose initial SELECT missed the row (e.g. race) and hits IntegrityError
    async with factory() as s2:
        r2 = IOCRepository(session=s2, dedup=RedisDeduplicator(fake_redis))
        outcome = await r2.upsert_ioc(IOCIngestItem(raw_value="8.8.4.4", source_name="source_b"))
        await s2.commit()
        assert outcome is not None
        assert outcome.created is False
        assert outcome.ioc.observation_count == 2

    check_resp = await api_client.get("/api/v1/iocs?q=8.8.4.4")
    assert check_resp.status_code == 200
    assert check_resp.json()["total"] == 1
    assert len(check_resp.json()["items"][0]["sources"]) == 2
