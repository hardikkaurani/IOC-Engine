from __future__ import annotations

import logging
from datetime import UTC, datetime

import httpx
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models import IngestionRun
from app.services.dedup import RedisDeduplicator
from app.services.feeds.base import BaseThreatFeed, FeedFetchError
from app.services.feeds.cisa_kev import CisaKevFeed
from app.services.feeds.emerging_threats import EmergingThreatsFeed
from app.services.feeds.feodo import FeodoTrackerFeed
from app.services.feeds.urlhaus import URLhausFeed
from app.services.repository import IOCRepository

logger = logging.getLogger(__name__)

FEED_REGISTRY: dict[str, BaseThreatFeed] = {
    "feodo_tracker": FeodoTrackerFeed(),
    "urlhaus": URLhausFeed(),
    "cisa_kev": CisaKevFeed(),
    "emerging_threats": EmergingThreatsFeed(),
}


def list_available_feeds() -> list[dict[str, str | bool]]:
    return [
        {
            "name": feed.name,
            "url": feed.url,
            "description": feed.description,
            "configured": feed.is_configured(),
        }
        for feed in FEED_REGISTRY.values()
    ]


async def _urlhaus_cooldown_remaining(session: AsyncSession, min_interval: int) -> int:
    if min_interval <= 0:
        return 0
    stmt = (
        select(IngestionRun)
        .where(
            IngestionRun.source_name == "urlhaus",
            IngestionRun.status.in_(["completed", "partial"]),
            IngestionRun.finished_at.is_not(None),
        )
        .order_by(desc(IngestionRun.finished_at))
        .limit(1)
    )
    last_run = (await session.execute(stmt)).scalar_one_or_none()
    if last_run is None or last_run.finished_at is None:
        return 0
    finished = last_run.finished_at
    if finished.tzinfo is None:
        finished = finished.replace(tzinfo=UTC)
    elapsed = (datetime.now(UTC) - finished).total_seconds()
    if elapsed < min_interval:
        return max(1, int(min_interval - elapsed))
    return 0


async def run_feed_ingestion(
    session: AsyncSession,
    dedup: RedisDeduplicator | None,
    *,
    sources: list[str] | None = None,
    max_records: int | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[IngestionRun]:
    settings = get_settings()
    limit = max_records or settings.feed_max_records_per_run

    selected_names = sources if sources else list(FEED_REGISTRY.keys())
    repo = IOCRepository(session=session, dedup=dedup)
    runs: list[IngestionRun] = []

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=settings.feed_request_timeout_seconds,
        follow_redirects=True,
    )

    try:
        for name in selected_names:
            feed = FEED_REGISTRY.get(name)
            if feed is None:
                run = await repo.create_run(name)
                await repo.finish_run(
                    run,
                    status="failed",
                    records_fetched=0,
                    records_valid=0,
                    records_malformed=0,
                    records_new=0,
                    records_deduplicated=0,
                    error_message=f"Unknown feed source '{name}'",
                )
                await session.commit()
                runs.append(run)
                continue

            if not feed.is_configured():
                run = await repo.create_run(feed.name)
                await repo.finish_run(
                    run,
                    status="unconfigured",
                    records_fetched=0,
                    records_valid=0,
                    records_malformed=0,
                    records_new=0,
                    records_deduplicated=0,
                    error_message="URLHAUS_AUTH_KEY is not configured; skipping URLhaus export",
                )
                await session.commit()
                runs.append(run)
                continue

            if feed.name == "urlhaus":
                remaining = await _urlhaus_cooldown_remaining(
                    session, settings.urlhaus_min_interval_seconds
                )
                if remaining > 0:
                    run = await repo.create_run(feed.name)
                    await repo.finish_run(
                        run,
                        status="rate_limited",
                        records_fetched=0,
                        records_valid=0,
                        records_malformed=0,
                        records_new=0,
                        records_deduplicated=0,
                        error_message=(
                            f"Respecting URLhaus 5-minute minimum download interval "
                            f"(retry in {remaining}s)"
                        ),
                    )
                    await session.commit()
                    runs.append(run)
                    continue

            run = await repo.create_run(feed.name)
            await session.commit()

            try:
                batch = await feed.fetch_and_parse(max_records=limit, client=client)

                valid = 0
                malformed = batch.malformed_count
                created = 0
                deduplicated = 0

                for item in batch.items:
                    outcome = await repo.upsert_ioc(item)
                    if outcome is None:
                        malformed += 1
                        continue
                    valid += 1
                    if outcome.created:
                        created += 1
                    elif outcome.deduplicated:
                        deduplicated += 1

                status = "completed"
                if valid == 0 and malformed > 0:
                    status = "partial"

                await repo.finish_run(
                    run,
                    status=status,
                    records_fetched=batch.total_raw,
                    records_valid=valid,
                    records_malformed=malformed,
                    records_new=created,
                    records_deduplicated=deduplicated,
                )
                await session.commit()
                runs.append(run)
            except FeedFetchError as exc:
                logger.error("Feed %s fetch failed: %s", feed.name, exc)
                await session.rollback()
                await repo.finish_run(
                    run,
                    status="failed",
                    records_fetched=0,
                    records_valid=0,
                    records_malformed=0,
                    records_new=0,
                    records_deduplicated=0,
                    error_message=str(exc)[:500],
                )
                await session.commit()
                runs.append(run)
            except Exception as exc:
                logger.exception("Unexpected error ingesting feed %s", feed.name)
                await session.rollback()
                await repo.finish_run(
                    run,
                    status="failed",
                    records_fetched=0,
                    records_valid=0,
                    records_malformed=0,
                    records_new=0,
                    records_deduplicated=0,
                    error_message=f"Internal ingestion error: {type(exc).__name__}",
                )
                await session.commit()
                runs.append(run)
    finally:
        if owns_client:
            await client.aclose()

    return runs
