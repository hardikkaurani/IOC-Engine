from __future__ import annotations

from collections.abc import Iterator

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import get_settings
from app.db import close_connections, override_db_for_tests
from tests.conftest import FakeRedis


@pytest.fixture
def configured_api_key() -> Iterator[str]:
    settings = get_settings()
    orig_key = settings.api_key
    orig_env = settings.app_env
    orig_rl = settings.rate_limit_enabled
    orig_rpm = settings.rate_limit_requests_per_minute
    settings.api_key = "test-secret-key-123"
    settings.app_env = "production"
    try:
        yield settings.api_key
    finally:
        settings.api_key = orig_key
        settings.app_env = orig_env
        settings.rate_limit_enabled = orig_rl
        settings.rate_limit_requests_per_minute = orig_rpm


@pytest.mark.asyncio
async def test_api_key_auth_and_public_health(
    api_client: AsyncClient, configured_api_key: str
) -> None:
    # Public health & readiness do not require API key
    assert (await api_client.get("/health")).status_code == 200
    assert (await api_client.get("/ready")).status_code == 200

    # Write endpoints reject missing or invalid X-API-Key
    no_key = await api_client.post(
        "/api/v1/iocs",
        json={"items": [{"raw_value": "45.155.205.91", "source_name": "manual"}]},
    )
    assert no_key.status_code == 401

    bad_key = await api_client.post(
        "/api/v1/iocs",
        headers={"X-API-Key": "wrong-key"},
        json={"items": [{"raw_value": "45.155.205.91", "source_name": "manual"}]},
    )
    assert bad_key.status_code == 401

    extract_no_key = await api_client.post(
        "/api/v1/iocs/extract",
        json={"text": "45.155.205.91", "ingest": False},
    )
    assert extract_no_key.status_code == 401

    ingest_no_key = await api_client.post("/api/v1/feeds/ingest", json={})
    assert ingest_no_key.status_code == 401

    # Valid X-API-Key succeeds
    ok_resp = await api_client.post(
        "/api/v1/iocs",
        headers={"X-API-Key": configured_api_key},
        json={"items": [{"raw_value": "45.155.205.91", "source_name": "manual"}]},
    )
    assert ok_resp.status_code == 201
    ioc_id = ok_resp.json()["items"][0]["id"]

    # Enrich endpoint also requires key
    assert (await api_client.post(f"/api/v1/iocs/{ioc_id}/enrich")).status_code == 401
    assert (
        await api_client.post(
            f"/api/v1/iocs/{ioc_id}/enrich",
            headers={"X-API-Key": configured_api_key},
        )
    ).status_code == 200


@pytest.mark.asyncio
async def test_production_fails_closed_when_api_key_empty(api_client: AsyncClient) -> None:
    settings = get_settings()
    orig_key = settings.api_key
    orig_env = settings.app_env
    settings.api_key = ""
    settings.app_env = "production"
    try:
        resp = await api_client.post(
            "/api/v1/iocs",
            json={"items": [{"raw_value": "45.155.205.91", "source_name": "manual"}]},
        )
        assert resp.status_code == 503
    finally:
        settings.api_key = orig_key
        settings.app_env = orig_env


@pytest.mark.asyncio
async def test_rate_limiting_and_cors(api_client: AsyncClient) -> None:
    settings = get_settings()
    orig_rl = settings.rate_limit_enabled
    orig_rpm = settings.rate_limit_requests_per_minute
    settings.rate_limit_enabled = True
    settings.rate_limit_requests_per_minute = 2
    try:
        # CORS allowed vs disallowed
        r1 = await api_client.get(
            "/api/v1/iocs", headers={"Origin": "http://localhost:8000"}
        )
        assert r1.status_code == 200
        assert r1.headers.get("access-control-allow-origin") == "http://localhost:8000"

        r2 = await api_client.get(
            "/api/v1/iocs", headers={"Origin": "https://evil.example"}
        )
        assert r2.status_code == 200
        assert "access-control-allow-origin" not in r2.headers

        # 3rd request within same minute hits 429
        r3 = await api_client.get("/api/v1/iocs")
        assert r3.status_code == 429
        assert "retry-after" in r3.headers

        # /health and /ready remain exempt from rate limiting
        assert (await api_client.get("/health")).status_code == 200
        assert (await api_client.get("/ready")).status_code == 200
    finally:
        settings.rate_limit_enabled = orig_rl
        settings.rate_limit_requests_per_minute = orig_rpm


@pytest.mark.asyncio
async def test_readiness_fails_when_schema_missing_and_graceful_shutdown(
    api_client: AsyncClient, fake_redis: FakeRedis
) -> None:
    empty_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    override_db_for_tests(empty_engine, fake_redis)
    try:
        ready_resp = await api_client.get("/ready")
        assert ready_resp.status_code == 503
        assert ready_resp.json()["postgres"] == "schema_missing"

        # Verify connection cleanup runs cleanly
        await close_connections()
        async with empty_engine.connect() as conn:
            res = await conn.execute(text("SELECT 1"))
            assert res.scalar_one() == 1
    finally:
        await empty_engine.dispose()
