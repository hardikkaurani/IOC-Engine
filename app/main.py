from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.api.routes_feeds import router as feeds_router
from app.api.routes_iocs import router as iocs_router
from app.api.routes_stats import router as stats_router
from app.config import get_settings
from app.db import close_connections, get_engine, get_redis
from app.schemas import HealthResponse
from app.security import RateLimitMiddleware
from app.services.dedup import RedisDeduplicator

settings = get_settings()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    logger.info("Starting %s (env=%s)", settings.app_name, settings.app_env)
    yield
    await close_connections()
    logger.info("Closed database and Redis connections cleanly")


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Threat Intelligence MVP for IOC ingestion, normalization, deduplication, enrichment, and search.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)
app.add_middleware(RateLimitMiddleware)

app.include_router(iocs_router)
app.include_router(feeds_router)
app.include_router(stats_router)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


async def _check_dependencies() -> HealthResponse:
    pg_status = "ok"
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        logger.warning("Postgres healthcheck failed: %s", exc)
        pg_status = "unavailable"

    dedup = RedisDeduplicator(get_redis())
    redis_ok = await dedup.ping()
    redis_status = "ok" if redis_ok else "unavailable"

    overall = "ok" if pg_status == "ok" and redis_status == "ok" else "degraded"
    return HealthResponse(status=overall, postgres=pg_status, redis=redis_status)


@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health() -> HealthResponse | JSONResponse:
    """Liveness/dependency health check. Returns 503 if PostgreSQL is unreachable."""
    payload = await _check_dependencies()
    if payload.postgres != "ok":
        return JSONResponse(status_code=503, content=payload.model_dump())
    return payload


@app.get("/ready", response_model=HealthResponse, tags=["Health"])
async def ready() -> HealthResponse | JSONResponse:
    """Readiness check verifying schema migrations are applied and PostgreSQL is reachable."""
    payload = await _check_dependencies()
    if payload.postgres != "ok":
        return JSONResponse(status_code=503, content=payload.model_dump())
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM iocs LIMIT 1"))
    except Exception as exc:
        logger.warning("Readiness schema check failed: %s", exc)
        return JSONResponse(
            status_code=503,
            content=HealthResponse(
                status="not_ready",
                postgres="schema_missing",
                redis=payload.redis,
            ).model_dump(),
        )
    return payload
