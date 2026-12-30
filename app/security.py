from __future__ import annotations

import hmac
import logging
import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.config import get_settings
from app.db import get_redis

logger = logging.getLogger(__name__)

_RATE_LIMIT_EXEMPT_PATHS = {"/health", "/ready", "/docs", "/openapi.json", "/redoc", "/"}


async def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Validate X-API-Key using constant-time comparison. Never logs key material."""
    settings = get_settings()
    expected = settings.api_key

    if not expected:
        if settings.app_env.lower() == "production":
            raise HTTPException(
                status_code=503,
                detail="Write endpoints are disabled: API_KEY is not configured",
            )
        # In non-production local dev without API_KEY set, allow local testing
        return

    if not x_api_key or not hmac.compare_digest(
        x_api_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing X-API-Key header",
            headers={"WWW-Authenticate": "ApiKey"},
        )


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-IP sliding/fixed-window rate limiter with Redis + in-memory fallback."""

    def __init__(self, app: object) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        settings = get_settings()
        if not settings.rate_limit_enabled or request.url.path in _RATE_LIMIT_EXEMPT_PATHS:
            return await call_next(request)

        limit = max(1, settings.rate_limit_requests_per_minute)
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = await self._check_rate_limit(client_ip, limit)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)

    async def _check_rate_limit(self, client_ip: str, limit: int) -> tuple[bool, int]:
        bucket = int(time.time() // 60)
        redis_key = f"ioc:ratelimit:{client_ip}:{bucket}"
        try:
            redis = get_redis()
            count = await redis.incr(redis_key)
            if count == 1:
                await redis.expire(redis_key, 60)
            if count > limit:
                ttl = await redis.ttl(redis_key)
                return False, max(1, int(ttl) if ttl and ttl > 0 else 60)
            return True, 0
        except (RedisError, OSError, RuntimeError):
            # In-memory fallback when Redis is unavailable
            now = time.monotonic()
            window = self._memory_windows[client_ip]
            while window and now - window[0] >= 60.0:
                window.popleft()
            if len(window) >= limit:
                retry_after = max(1, int(60.0 - (now - window[0])))
                return False, retry_after
            window.append(now)
            return True, 0
