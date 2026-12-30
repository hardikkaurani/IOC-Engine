from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import IngestionRun, IOCRecord, IOCSource, utcnow
from app.schemas import IOCIngestItem, IOCType
from app.services.dedup import RedisDeduplicator
from app.services.enrichment import build_local_enrichment, compute_threat_score
from app.services.normalizer import normalize_ioc, sanitize_raw_indicator


@dataclass(slots=True)
class UpsertOutcome:
    ioc: IOCRecord
    created: bool
    deduplicated: bool


def _merge_tags(existing: list[str], incoming: list[str]) -> list[str]:
    merged: dict[str, str] = {}
    for tag in existing + incoming:
        cleaned = tag.strip()
        if cleaned:
            merged.setdefault(cleaned.lower(), cleaned)
    return sorted(merged.values(), key=str.lower)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


class IOCRepository:
    def __init__(self, session: AsyncSession, dedup: RedisDeduplicator | None = None) -> None:
        self.session = session
        self.dedup = dedup

    async def upsert_ioc(
        self,
        item: IOCIngestItem,
        *,
        allow_private: bool | None = None,
    ) -> UpsertOutcome | None:
        """Normalize, deduplicate (Redis-assisted + DB-enforced), enrich, and persist an IOC."""
        norm = normalize_ioc(item.raw_value, item.ioc_type, allow_private=allow_private)
        if norm is None:
            return None

        source_name = item.source_name.strip().lower()
        safe_raw = sanitize_raw_indicator(item.raw_value)
        now = utcnow()
        observed_at = item.reported_at or now
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=UTC)

        # Redis fast-path check for same-(source, type, value) duplicate within TTL
        redis_hit = False
        if self.dedup is not None:
            redis_hit = await self.dedup.check_and_mark(
                source_name, norm.ioc_type.value, norm.value
            )

        stmt = (
            select(IOCRecord)
            .options(selectinload(IOCRecord.sources))
            .where(IOCRecord.ioc_type == norm.ioc_type.value, IOCRecord.value == norm.value)
        )
        result = await self.session.execute(stmt)
        existing = result.scalar_one_or_none()

        if existing is None:
            # New IOC record; use a savepoint to recover cleanly from concurrent INSERT races
            tags = _merge_tags([], item.tags)
            enrichment = build_local_enrichment(norm.ioc_type.value, norm.value, tags)
            score, severity, breakdown = compute_threat_score(
                ioc_type=norm.ioc_type.value,
                sources=[source_name],
                confidence=item.confidence,
                observation_count=1,
                tags=tags,
                last_seen=observed_at,
                enrichment=enrichment,
                now=now,
            )

            record = IOCRecord(
                ioc_type=norm.ioc_type.value,
                value=norm.value,
                threat_score=score,
                severity=severity,
                confidence=item.confidence,
                score_breakdown=breakdown,
                enrichment=enrichment,
                tags=tags,
                observation_count=1,
                is_active=True,
                first_seen=observed_at,
                last_seen=observed_at,
                ingested_at=now,
                updated_at=now,
            )
            source_row = IOCSource(
                source_name=source_name,
                source_url=item.source_url,
                source_ref=item.source_ref,
                raw_indicator=safe_raw,
                description=item.description,
                confidence=item.confidence,
                extra_metadata=item.extra_metadata,
                reported_at=item.reported_at,
                ingested_at=now,
                last_observed_at=now,
            )
            record.sources.append(source_row)
            try:
                async with self.session.begin_nested():
                    self.session.add(record)
                    await self.session.flush()
                return UpsertOutcome(ioc=record, created=True, deduplicated=False)
            except IntegrityError:
                # Concurrent writer inserted the same (ioc_type, value) first; re-fetch and update
                result = await self.session.execute(stmt)
                existing = result.scalar_one_or_none()
                if existing is None:
                    # Other writer rolled back or isn't visible yet; retry insert once
                    async with self.session.begin_nested():
                        self.session.add(record)
                        await self.session.flush()
                    return UpsertOutcome(ioc=record, created=True, deduplicated=False)

        existing.observation_count += 1
        existing_last = _ensure_utc(existing.last_seen)
        existing_first = _ensure_utc(existing.first_seen)
        if observed_at > existing_last:
            existing.last_seen = observed_at
        if observed_at < existing_first:
            existing.first_seen = observed_at
        existing.updated_at = now
        existing.tags = _merge_tags(existing.tags or [], item.tags)

        existing_source = next(
            (s for s in existing.sources if s.source_name == source_name),
            None,
        )

        if existing_source is not None:
            existing_source.last_observed_at = now
            if item.confidence > existing_source.confidence:
                existing_source.confidence = item.confidence
            if item.description and not existing_source.description:
                existing_source.description = item.description
            if item.extra_metadata:
                merged_meta = dict(existing_source.extra_metadata or {})
                merged_meta.update(item.extra_metadata)
                existing_source.extra_metadata = merged_meta
            deduplicated = True
        else:
            new_source = IOCSource(
                ioc_id=existing.id,
                source_name=source_name,
                source_url=item.source_url,
                source_ref=item.source_ref,
                raw_indicator=safe_raw,
                description=item.description,
                confidence=item.confidence,
                extra_metadata=item.extra_metadata,
                reported_at=item.reported_at,
                ingested_at=now,
                last_observed_at=now,
            )
            try:
                async with self.session.begin_nested():
                    self.session.add(new_source)
                    await self.session.flush()
                existing.sources.append(new_source)
                deduplicated = False if not redis_hit else False
            except IntegrityError:
                await self.session.refresh(existing, attribute_names=["sources"])
                deduplicated = True

        # Recompute enrichment & threat score
        source_names = [s.source_name for s in existing.sources]
        max_conf = max([s.confidence for s in existing.sources] + [item.confidence])
        existing.confidence = max_conf
        existing.enrichment = build_local_enrichment(
            existing.ioc_type, existing.value, existing.tags
        )
        score, severity, breakdown = compute_threat_score(
            ioc_type=existing.ioc_type,
            sources=source_names,
            confidence=max_conf,
            observation_count=existing.observation_count,
            tags=existing.tags,
            last_seen=existing.last_seen,
            enrichment=existing.enrichment,
            now=now,
        )
        existing.threat_score = score
        existing.severity = severity
        existing.score_breakdown = breakdown

        await self.session.flush()
        return UpsertOutcome(ioc=existing, created=False, deduplicated=deduplicated)

    async def get_ioc_by_id(self, ioc_id: int) -> IOCRecord | None:
        stmt = (
            select(IOCRecord)
            .options(selectinload(IOCRecord.sources))
            .where(IOCRecord.id == ioc_id)
        )
        res = await self.session.execute(stmt)
        return res.scalar_one_or_none()

    async def re_enrich_ioc(self, ioc_id: int) -> IOCRecord | None:
        record = await self.get_ioc_by_id(ioc_id)
        if record is None:
            return None
        now = utcnow()
        source_names = [s.source_name for s in record.sources]
        record.enrichment = build_local_enrichment(record.ioc_type, record.value, record.tags or [])
        score, severity, breakdown = compute_threat_score(
            ioc_type=record.ioc_type,
            sources=source_names,
            confidence=record.confidence,
            observation_count=record.observation_count,
            tags=record.tags or [],
            last_seen=record.last_seen,
            enrichment=record.enrichment,
            now=now,
        )
        record.threat_score = score
        record.severity = severity
        record.score_breakdown = breakdown
        record.updated_at = now
        await self.session.commit()
        await self.session.refresh(record)
        return record

    async def search_iocs(
        self,
        *,
        q: str | None = None,
        ioc_type: IOCType | None = None,
        severity: str | None = None,
        source: str | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        tag: str | None = None,
        is_active: bool | None = None,
        sort_by: str = "last_seen",
        sort_order: str = "desc",
        page: int = 1,
        page_size: int = 25,
    ) -> tuple[list[IOCRecord], int, int]:
        filters: list[Any] = []
        if q:
            escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
            filters.append(or_(IOCRecord.value.ilike(pattern, escape="\\")))
        if ioc_type is not None:
            filters.append(IOCRecord.ioc_type == ioc_type.value)
        if severity:
            filters.append(IOCRecord.severity == severity.lower())
        if min_score is not None:
            filters.append(IOCRecord.threat_score >= min_score)
        if max_score is not None:
            filters.append(IOCRecord.threat_score <= max_score)
        if is_active is not None:
            filters.append(IOCRecord.is_active == is_active)
        if source:
            filters.append(IOCRecord.sources.any(IOCSource.source_name == source.lower()))

        # Tag filter (works cleanly across both PostgreSQL JSON and SQLite JSON in tests)
        stmt = select(IOCRecord).options(selectinload(IOCRecord.sources))
        count_stmt = select(func.count(IOCRecord.id))
        if filters:
            stmt = stmt.where(*filters)
            count_stmt = count_stmt.where(*filters)

        sort_columns = {
            "threat_score": IOCRecord.threat_score,
            "last_seen": IOCRecord.last_seen,
            "first_seen": IOCRecord.first_seen,
            "observation_count": IOCRecord.observation_count,
            "ingested_at": IOCRecord.ingested_at,
        }
        sort_col = sort_columns.get(sort_by, IOCRecord.last_seen)
        order_fn = asc if sort_order.lower() == "asc" else desc

        if tag:
            # Fetch matching rows and filter tag case-insensitively to remain portable across SQLite & Postgres
            all_res = await self.session.execute(stmt.order_by(order_fn(sort_col), desc(IOCRecord.id)))
            needle = tag.strip().lower()
            matched = [
                row
                for row in all_res.scalars().all()
                if any(needle in t.lower() for t in (row.tags or []))
            ]
            total = len(matched)
            total_pages = max(1, math.ceil(total / page_size)) if total else 1
            offset = (page - 1) * page_size
            return matched[offset : offset + page_size], total, total_pages

        total_res = await self.session.execute(count_stmt)
        total = int(total_res.scalar_one() or 0)
        total_pages = max(1, math.ceil(total / page_size)) if total else 1
        offset = (page - 1) * page_size

        stmt = stmt.order_by(order_fn(sort_col), desc(IOCRecord.id)).offset(offset).limit(page_size)
        rows_res = await self.session.execute(stmt)
        return list(rows_res.scalars().all()), total, total_pages

    async def create_run(self, source_name: str) -> IngestionRun:
        run = IngestionRun(source_name=source_name, status="running", started_at=utcnow())
        self.session.add(run)
        await self.session.flush()
        return run

    async def finish_run(
        self,
        run: IngestionRun,
        *,
        status: str,
        records_fetched: int,
        records_valid: int,
        records_malformed: int,
        records_new: int,
        records_deduplicated: int,
        error_message: str | None = None,
    ) -> IngestionRun:
        run.status = status
        run.finished_at = utcnow()
        run.records_fetched = records_fetched
        run.records_valid = records_valid
        run.records_malformed = records_malformed
        run.records_new = records_new
        run.records_deduplicated = records_deduplicated
        run.error_message = error_message
        await self.session.flush()
        return run

    async def list_runs(self, page: int = 1, page_size: int = 20) -> tuple[list[IngestionRun], int, int]:
        total_res = await self.session.execute(select(func.count(IngestionRun.id)))
        total = int(total_res.scalar_one() or 0)
        total_pages = max(1, math.ceil(total / page_size)) if total else 1
        offset = (page - 1) * page_size
        stmt = (
            select(IngestionRun)
            .order_by(desc(IngestionRun.started_at), desc(IngestionRun.id))
            .offset(offset)
            .limit(page_size)
        )
        res = await self.session.execute(stmt)
        return list(res.scalars().all()), total, total_pages

    async def get_stats(self) -> dict[str, Any]:
        total_iocs = int((await self.session.execute(select(func.count(IOCRecord.id)))).scalar_one() or 0)
        active_iocs = int(
            (
                await self.session.execute(
                    select(func.count(IOCRecord.id)).where(IOCRecord.is_active.is_(True))
                )
            ).scalar_one()
            or 0
        )
        total_sources = int(
            (await self.session.execute(select(func.count(IOCSource.id)))).scalar_one() or 0
        )

        sev_rows = await self.session.execute(
            select(IOCRecord.severity, func.count(IOCRecord.id)).group_by(IOCRecord.severity)
        )
        by_severity = {str(k): int(v) for k, v in sev_rows.all()}

        type_rows = await self.session.execute(
            select(IOCRecord.ioc_type, func.count(IOCRecord.id)).group_by(IOCRecord.ioc_type)
        )
        by_type = {str(k): int(v) for k, v in type_rows.all()}

        src_rows = await self.session.execute(
            select(IOCSource.source_name, func.count(IOCSource.id)).group_by(IOCSource.source_name)
        )
        by_source = {str(k): int(v) for k, v in src_rows.all()}

        runs, _, _ = await self.list_runs(page=1, page_size=10)

        top_stmt = (
            select(IOCRecord)
            .options(selectinload(IOCRecord.sources))
            .order_by(desc(IOCRecord.threat_score), desc(IOCRecord.last_seen))
            .limit(5)
        )
        top_threats = list((await self.session.execute(top_stmt)).scalars().all())

        return {
            "total_iocs": total_iocs,
            "active_iocs": active_iocs,
            "total_sources_records": total_sources,
            "by_severity": by_severity,
            "by_type": by_type,
            "by_source": by_source,
            "recent_runs": runs,
            "top_threats": top_threats,
        }
