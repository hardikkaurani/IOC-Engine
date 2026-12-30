from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session
from app.schemas import IngestionRunOut, IOCOut, StatsResponse
from app.services.repository import IOCRepository

router = APIRouter(prefix="/api/v1/stats", tags=["Stats"])


@router.get("", response_model=StatsResponse)
async def get_stats(session: AsyncSession = Depends(get_db_session)) -> StatsResponse:
    repo = IOCRepository(session=session)
    stats = await repo.get_stats()
    return StatsResponse(
        total_iocs=stats["total_iocs"],
        active_iocs=stats["active_iocs"],
        total_sources_records=stats["total_sources_records"],
        by_severity=stats["by_severity"],
        by_type=stats["by_type"],
        by_source=stats["by_source"],
        recent_runs=[IngestionRunOut.model_validate(r) for r in stats["recent_runs"]],
        top_threats=[IOCOut.model_validate(t) for t in stats["top_threats"]],
    )
