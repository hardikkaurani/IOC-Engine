from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session, get_redis
from app.schemas import FeedIngestRequest, IngestionRunOut, PaginatedRunsResponse
from app.security import require_api_key
from app.services.dedup import RedisDeduplicator
from app.services.feeds.manager import list_available_feeds, run_feed_ingestion
from app.services.repository import IOCRepository

router = APIRouter(prefix="/api/v1/feeds", tags=["Feeds"])


@router.get("")
async def get_feeds() -> dict[str, list[dict[str, str | bool]]]:
    return {"feeds": list_available_feeds()}


@router.post("/ingest", response_model=list[IngestionRunOut], dependencies=[Depends(require_api_key)])
async def ingest_feeds(
    payload: FeedIngestRequest | None = None,
    session: AsyncSession = Depends(get_db_session),
) -> list[IngestionRunOut]:
    req = payload or FeedIngestRequest()
    dedup = RedisDeduplicator(get_redis())
    runs = await run_feed_ingestion(
        session=session,
        dedup=dedup,
        sources=req.sources,
        max_records=req.max_records,
    )
    return [IngestionRunOut.model_validate(run) for run in runs]


@router.get("/runs", response_model=PaginatedRunsResponse)
async def get_ingestion_runs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedRunsResponse:
    repo = IOCRepository(session=session)
    runs, total, total_pages = await repo.list_runs(page=page, page_size=page_size)
    return PaginatedRunsResponse(
        items=[IngestionRunOut.model_validate(run) for run in runs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
