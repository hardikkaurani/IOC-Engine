from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session, get_redis
from app.schemas import (
    ExtractedIndicator,
    IOCBatchCreateRequest,
    IOCBatchCreateResponse,
    IOCIngestItem,
    IOCOut,
    IOCType,
    PaginatedIOCsResponse,
    Severity,
    TextExtractRequest,
    TextExtractResponse,
)
from app.security import require_api_key
from app.services.dedup import RedisDeduplicator
from app.services.normalizer import extract_iocs_from_text
from app.services.repository import IOCRepository

router = APIRouter(prefix="/api/v1/iocs", tags=["IOCs"])


@router.get("", response_model=PaginatedIOCsResponse)
async def list_iocs(
    q: str | None = Query(default=None, description="Substring search on normalized IOC value"),
    ioc_type: IOCType | None = Query(default=None, description="Filter by IOC type"),
    severity: Severity | None = Query(default=None, description="Filter by severity (low|medium|high|critical)"),
    source: str | None = Query(default=None, description="Filter by source_name"),
    min_score: int | None = Query(default=None, ge=0, le=100),
    max_score: int | None = Query(default=None, ge=0, le=100),
    tag: str | None = Query(default=None, description="Filter by tag substring"),
    is_active: bool | None = Query(default=None),
    sort_by: str = Query(
        default="last_seen",
        pattern="^(threat_score|last_seen|first_seen|observation_count|ingested_at)$",
    ),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedIOCsResponse:
    repo = IOCRepository(session=session)
    items, total, total_pages = await repo.search_iocs(
        q=q,
        ioc_type=ioc_type,
        severity=severity.value if severity is not None else None,
        source=source,
        min_score=min_score,
        max_score=max_score,
        tag=tag,
        is_active=is_active,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )
    return PaginatedIOCsResponse(
        items=[IOCOut.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{ioc_id}", response_model=IOCOut)
async def get_ioc(
    ioc_id: int,
    session: AsyncSession = Depends(get_db_session),
) -> IOCOut:
    repo = IOCRepository(session=session)
    record = await repo.get_ioc_by_id(ioc_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    return IOCOut.model_validate(record)


@router.post("/{ioc_id}/enrich", response_model=IOCOut, dependencies=[Depends(require_api_key)])
async def enrich_ioc(
    ioc_id: int,
    session: AsyncSession = Depends(get_db_session),
) -> IOCOut:
    repo = IOCRepository(session=session)
    record = await repo.re_enrich_ioc(ioc_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    return IOCOut.model_validate(record)


@router.post("", response_model=IOCBatchCreateResponse, status_code=201, dependencies=[Depends(require_api_key)])
async def ingest_iocs(
    payload: IOCBatchCreateRequest,
    session: AsyncSession = Depends(get_db_session),
) -> IOCBatchCreateResponse:
    dedup = RedisDeduplicator(get_redis())
    repo = IOCRepository(session=session, dedup=dedup)

    valid = 0
    malformed = 0
    created = 0
    deduplicated = 0
    errors: list[str] = []
    out_items: list[IOCOut] = []

    for idx, item in enumerate(payload.items):
        outcome = await repo.upsert_ioc(item)
        if outcome is None:
            malformed += 1
            preview = item.raw_value[:80].replace("\n", " ").replace("\r", "")
            errors.append(f"Item {idx}: invalid or disallowed IOC '{preview}'")
            continue
        valid += 1
        if outcome.created:
            created += 1
        elif outcome.deduplicated:
            deduplicated += 1
        out_items.append(IOCOut.model_validate(outcome.ioc))

    await session.commit()
    return IOCBatchCreateResponse(
        submitted=len(payload.items),
        valid=valid,
        malformed=malformed,
        created=created,
        deduplicated=deduplicated,
        errors=errors,
        items=out_items,
    )


@router.post("/extract", response_model=TextExtractResponse, dependencies=[Depends(require_api_key)])
async def extract_iocs(
    payload: TextExtractRequest,
    session: AsyncSession = Depends(get_db_session),
) -> TextExtractResponse:
    extracted = extract_iocs_from_text(payload.text)
    indicators = [
        ExtractedIndicator(ioc_type=item.ioc_type, value=item.value, raw_value=item.raw_value)
        for item in extracted
    ]

    ingested_resp: IOCBatchCreateResponse | None = None
    if payload.ingest and indicators:
        dedup = RedisDeduplicator(get_redis())
        repo = IOCRepository(session=session, dedup=dedup)
        created = 0
        deduplicated = 0
        out_items: list[IOCOut] = []
        for ind in indicators:
            outcome = await repo.upsert_ioc(
                IOCIngestItem(
                    raw_value=ind.value,
                    ioc_type=ind.ioc_type,
                    source_name=payload.source_name,
                    tags=payload.tags,
                )
            )
            if outcome is not None:
                if outcome.created:
                    created += 1
                elif outcome.deduplicated:
                    deduplicated += 1
                out_items.append(IOCOut.model_validate(outcome.ioc))
        await session.commit()
        ingested_resp = IOCBatchCreateResponse(
            submitted=len(indicators),
            valid=len(out_items),
            malformed=0,
            created=created,
            deduplicated=deduplicated,
            errors=[],
            items=out_items,
        )

    return TextExtractResponse(
        extracted_count=len(indicators),
        indicators=indicators,
        ingested=ingested_resp,
    )
