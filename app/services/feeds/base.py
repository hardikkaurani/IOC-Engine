from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from app.config import get_settings
from app.schemas import IOCIngestItem

logger = logging.getLogger(__name__)


class FeedFetchError(Exception):
    """Raised when a feed cannot be fetched after exhausting retries."""


@dataclass(slots=True)
class ParsedFeedBatch:
    items: list[IOCIngestItem] = field(default_factory=list)
    total_raw: int = 0
    malformed_count: int = 0


def parse_iso_datetime(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    # Handle common formats: ISO8601, "YYYY-MM-DD HH:MM:SS", "YYYY-MM-DD"
    for candidate in (cleaned, cleaned.replace("Z", "+00:00")):
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


async def fetch_with_retries(
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    timeout_seconds: float | None = None,
    max_retries: int | None = None,
    backoff_base: float | None = None,
    redacted_url: str | None = None,
) -> httpx.Response:
    """Fetch a URL with timeout, 429 Retry-After handling, and exponential backoff."""
    settings = get_settings()
    timeout = timeout_seconds or settings.feed_request_timeout_seconds
    retries = settings.feed_max_retries if max_retries is None else max_retries
    base_delay = settings.feed_backoff_base_seconds if backoff_base is None else backoff_base
    safe_url = redacted_url or url

    headers = {
        "User-Agent": "IOC-Engine/1.0.0 (ThreatIntel-MVP; +https://github.com/hardikkaurani/IOC-Engine)",
        "Accept": "application/json, text/csv, text/plain, */*",
    }

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    last_exc: Exception | None = None

    try:
        for attempt in range(retries + 1):
            try:
                response = await http_client.get(url, headers=headers, timeout=timeout)
                if response.status_code == 429:
                    retry_after_raw = response.headers.get("Retry-After")
                    delay = base_delay * (2**attempt)
                    if retry_after_raw:
                        try:
                            delay = max(0.0, min(60.0, float(retry_after_raw.strip())))
                        except ValueError:
                            pass
                    logger.warning(
                        "Rate limited (429) fetching %s (attempt %d/%d); sleeping %.1fs",
                        safe_url,
                        attempt + 1,
                        retries + 1,
                        delay,
                    )
                    if attempt < retries:
                        await asyncio.sleep(delay)
                        continue
                    response.raise_for_status()

                if 500 <= response.status_code < 600:
                    logger.warning(
                        "Server error %d fetching %s (attempt %d/%d)",
                        response.status_code,
                        safe_url,
                        attempt + 1,
                        retries + 1,
                    )
                    if attempt < retries:
                        await asyncio.sleep(base_delay * (2**attempt))
                        continue
                    response.raise_for_status()

                response.raise_for_status()
                return response
            except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                last_exc = exc
                if isinstance(exc, httpx.HTTPStatusError) and 400 <= exc.response.status_code < 500:
                    if exc.response.status_code != 429:
                        raise FeedFetchError(
                            f"HTTP {exc.response.status_code} from {safe_url}"
                        ) from None
                if attempt < retries:
                    delay = base_delay * (2**attempt)
                    logger.warning(
                        "Transient error fetching %s (attempt %d/%d): %s",
                        safe_url,
                        attempt + 1,
                        retries + 1,
                        type(exc).__name__,
                    )
                    await asyncio.sleep(delay)
                else:
                    break
        raise FeedFetchError(
            f"Failed to fetch {safe_url} after {retries + 1} attempts: {type(last_exc).__name__}"
        )
    finally:
        if owns_client:
            await http_client.aclose()


class BaseThreatFeed(ABC):
    name: str
    url: str
    description: str

    def is_configured(self) -> bool:
        return True

    def get_fetch_url(self) -> str:
        return self.url

    @abstractmethod
    def parse_response(self, response: httpx.Response, max_records: int) -> ParsedFeedBatch:
        """Parse raw HTTP response into validated IOCIngestItem objects."""

    async def fetch_and_parse(
        self,
        *,
        max_records: int = 1000,
        client: httpx.AsyncClient | None = None,
    ) -> ParsedFeedBatch:
        response = await fetch_with_retries(
            self.get_fetch_url(),
            client=client,
            redacted_url=self.url,
        )
        return self.parse_response(response, max_records=max_records)
