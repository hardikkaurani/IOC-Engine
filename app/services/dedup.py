from __future__ import annotations

import hashlib
import logging
from typing import Any

from redis.exceptions import RedisError

from app.config import get_settings

logger = logging.getLogger(__name__)


class RedisDeduplicator:
    """Redis-assisted deduplication cache with safe PostgreSQL fallback.

    Redis tracks `(source_name, ioc_type, value)` keys with a configurable TTL.
    - A cache hit means this exact source already reported this exact IOC recently.
      Callers can fast-path the duplicate (bumping `last_seen` / `observation_count`
      in PostgreSQL without re-inserting source rows).
    - A different `source_name` for the same IOC is a cache miss, ensuring
      multi-source attribution is never lost.
    - Any Redis error degrades gracefully to `False` (cache miss), letting
      PostgreSQL unique constraints guarantee correctness.
    """

    def __init__(self, redis_client: Any, ttl_seconds: int | None = None) -> None:
        self._redis = redis_client
        self._ttl = ttl_seconds or get_settings().redis_dedup_ttl_seconds

    @staticmethod
    def _make_key(source_name: str, ioc_type: str, value: str) -> str:
        digest = hashlib.sha256(f"{ioc_type}:{value}".encode()).hexdigest()
        return f"ioc:dedup:{source_name.lower()}:{ioc_type.lower()}:{digest}"

    async def ping(self) -> bool:
        try:
            res = await self._redis.ping()
            return bool(res)
        except (RedisError, OSError, RuntimeError) as exc:
            logger.warning("Redis ping failed: %s", exc)
            return False

    async def is_seen(self, source_name: str, ioc_type: str, value: str) -> bool:
        key = self._make_key(source_name, ioc_type, value)
        try:
            exists = await self._redis.exists(key)
            return bool(exists)
        except (RedisError, OSError, RuntimeError) as exc:
            logger.warning("Redis dedup lookup failed (falling back to DB): %s", exc)
            return False

    async def mark_seen(self, source_name: str, ioc_type: str, value: str) -> None:
        key = self._make_key(source_name, ioc_type, value)
        try:
            await self._redis.set(key, "1", ex=self._ttl)
        except (RedisError, OSError, RuntimeError) as exc:
            logger.warning("Redis dedup set failed (non-fatal): %s", exc)

    async def check_and_mark(self, source_name: str, ioc_type: str, value: str) -> bool:
        """Atomically check if `(source_name, ioc_type, value)` was seen and mark it.

        Returns True if already seen in Redis within TTL, False otherwise.
        """
        key = self._make_key(source_name, ioc_type, value)
        try:
            # SET NX EX returns True when key was newly set (not seen before),
            # None/False when key already existed (seen before).
            was_set = await self._redis.set(key, "1", ex=self._ttl, nx=True)
            return not bool(was_set)
        except (RedisError, OSError, RuntimeError) as exc:
            logger.warning("Redis check_and_mark failed (falling back to DB): %s", exc)
            return False
