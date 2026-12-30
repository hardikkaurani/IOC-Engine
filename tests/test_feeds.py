from __future__ import annotations

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import AsyncEngine

from app.services.feeds.base import FeedFetchError, fetch_with_retries
from app.services.feeds.cisa_kev import CisaKevFeed
from app.services.feeds.feodo import FeodoTrackerFeed
from app.services.feeds.urlhaus import URLhausFeed
from tests.conftest import FakeRedis


@pytest.mark.asyncio
@respx.mock
async def test_fetch_with_retries_handles_429_and_503() -> None:
    url = "https://example.test/feed.json"
    route = respx.get(url).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0.01"}),
            httpx.Response(503),
            httpx.Response(200, json=[{"ip_address": "45.155.205.91"}]),
        ]
    )
    resp = await fetch_with_retries(url, max_retries=3, backoff_base=0.01)
    assert resp.status_code == 200
    assert route.call_count == 3


@pytest.mark.asyncio
@respx.mock
async def test_fetch_with_retries_raises_on_404() -> None:
    url = "https://example.test/missing"
    respx.get(url).mock(return_value=httpx.Response(404))
    with pytest.raises(FeedFetchError):
        await fetch_with_retries(url, max_retries=2, backoff_base=0.01)


def test_feodo_parser_handles_malformed_rows() -> None:
    feed = FeodoTrackerFeed()
    resp = httpx.Response(
        200,
        json=[
            {"ip_address": "185.220.101.1", "malware": "QakBot", "status": "online"},
            {"ip_address": ""},
            "not-a-dict",
        ],
    )
    batch = feed.parse_response(resp, max_records=10)
    assert len(batch.items) == 1
    assert batch.malformed_count == 2
    assert batch.items[0].raw_value == "185.220.101.1"


def test_urlhaus_parser_handles_comments_and_malformed_csv() -> None:
    feed = URLhausFeed()
    csv_body = (
        "# URLhaus comment\n"
        '101,"2026-12-01 10:00:00","http://45.155.205.91:8080/payload.bin","online","2026-12-01","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/101/","rep"\n'
        '102,"2026-12-01","not-a-url","offline"\n'
    )
    resp = httpx.Response(200, text=csv_body)
    batch = feed.parse_response(resp, max_records=10)
    assert len(batch.items) == 1
    assert batch.malformed_count == 1
    assert batch.items[0].source_name == "urlhaus"


def test_cisa_kev_parser_extracts_cves() -> None:
    feed = CisaKevFeed()
    resp = httpx.Response(
        200,
        json={
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-3094",
                    "vendorProject": "XZ",
                    "product": "Utils",
                    "vulnerabilityName": "XZ Backdoor",
                    "dateAdded": "2024-03-29",
                    "knownRansomwareCampaignUse": "Unknown",
                },
                {"cveID": ""},
            ]
        },
    )
    batch = feed.parse_response(resp, max_records=10)
    assert len(batch.items) == 1
    assert batch.malformed_count == 1
    assert batch.items[0].raw_value == "CVE-2024-3094"


@pytest.mark.asyncio
async def test_urlhaus_unconfigured_graceful_handling(
    test_engine: AsyncEngine, fake_redis: FakeRedis
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.config import get_settings
    from app.services.dedup import RedisDeduplicator
    from app.services.feeds.manager import list_available_feeds, run_feed_ingestion

    settings = get_settings()
    orig_key = settings.urlhaus_auth_key
    settings.urlhaus_auth_key = ""
    try:
        feeds = {f["name"]: f for f in list_available_feeds()}
        assert feeds["urlhaus"]["configured"] is False
        assert "[REDACTED]" in str(feeds["urlhaus"]["url"])

        factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            runs = await run_feed_ingestion(
                session=session,
                dedup=RedisDeduplicator(fake_redis),
                sources=["urlhaus"],
                max_records=10,
            )
            assert len(runs) == 1
            assert runs[0].status == "unconfigured"
    finally:
        settings.urlhaus_auth_key = orig_key


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_v2_authenticated_success_and_cooldown(
    test_engine: AsyncEngine, fake_redis: FakeRedis
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.config import get_settings
    from app.services.dedup import RedisDeduplicator
    from app.services.feeds.manager import run_feed_ingestion

    secret_key = "super-secret-urlhaus-key-xyz"
    settings = get_settings()
    orig_key = settings.urlhaus_auth_key
    orig_interval = settings.urlhaus_min_interval_seconds
    settings.urlhaus_auth_key = secret_key
    settings.urlhaus_min_interval_seconds = 300

    export_url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{secret_key}/recent.csv"
    csv_body = (
        "# URLhaus recent export\n"
        "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '201,"2026-12-30 10:00:00","http://45.155.205.91:8080/drop.bin","online","2026-12-30","malware_download","elf,None","https://urlhaus.abuse.ch/url/201/","rep"\n'
        '202,"2026-12-30","bad-row"\n'
    )
    route = respx.get(export_url).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0.01"}),
            httpx.Response(200, text=csv_body),
        ]
    )

    try:
        factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            runs = await run_feed_ingestion(
                session=session,
                dedup=RedisDeduplicator(fake_redis),
                sources=["urlhaus"],
                max_records=10,
            )
            assert len(runs) == 1
            assert runs[0].status == "completed"
            assert runs[0].records_valid == 1
            assert runs[0].records_malformed == 1
            assert runs[0].records_new == 1
            assert route.call_count == 2

            # Immediate second call must respect 5-minute minimum interval
            runs2 = await run_feed_ingestion(
                session=session,
                dedup=RedisDeduplicator(fake_redis),
                sources=["urlhaus"],
                max_records=10,
            )
            assert len(runs2) == 1
            assert runs2[0].status == "rate_limited"
            assert secret_key not in (runs2[0].error_message or "")
    finally:
        settings.urlhaus_auth_key = orig_key
        settings.urlhaus_min_interval_seconds = orig_interval


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_v2_auth_failure_redacts_secret(
    test_engine: AsyncEngine, fake_redis: FakeRedis
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.config import get_settings
    from app.services.dedup import RedisDeduplicator
    from app.services.feeds.manager import run_feed_ingestion

    secret_key = "do-not-leak-this-key-999"
    settings = get_settings()
    orig_key = settings.urlhaus_auth_key
    settings.urlhaus_auth_key = secret_key

    export_url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{secret_key}/recent.csv"
    respx.get(export_url).mock(return_value=httpx.Response(401))

    try:
        factory = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            runs = await run_feed_ingestion(
                session=session,
                dedup=RedisDeduplicator(fake_redis),
                sources=["urlhaus"],
                max_records=10,
            )
            assert len(runs) == 1
            assert runs[0].status == "failed"
            assert runs[0].error_message is not None
            assert "[REDACTED]" in runs[0].error_message
            assert secret_key not in runs[0].error_message
    finally:
        settings.urlhaus_auth_key = orig_key
