# IOC-Engine Architecture

## System Overview

IOC-Engine is a single-service FastAPI threat intelligence platform backed by PostgreSQL 16 and Redis 7, packaged for reproducible local deployment via Docker Compose.

```
Public Feeds (Feodo, URLhaus, CISA KEV, Emerging Threats)
        │
        ▼  httpx (timeouts, 429 Retry-After, exponential backoff)
Feed Manager (app/services/feeds/manager.py)
        │
        ├──▶ Normalizer & Extractor (app/services/normalizer.py)
        │      • Refang (hxxps://, [.]), strip URL credentials
        │      • Filter private/loopback/multicast IPs
        │      • IDNA domain + punycode TLD validation
        │      • MD5/SHA1/SHA256/CVE canonicalization
        │
        ├──▶ Redis Deduplicator (app/services/dedup.py)
        │      • Atomic SET NX EX on (source_name, ioc_type, value)
        │      • Preserves distinct source attributions
        │      • Graceful fallback to PostgreSQL on Redis outage
        │
        └──▶ Repository & Scorer (app/services/repository.py, enrichment.py)
               • Savepoint-protected upserts (IntegrityError race recovery)
               • Transparent 0–100 score + rule breakdown
               • PostgreSQL persistence (iocs, ioc_sources, ingestion_runs)
```

## Database Schema (Managed via Alembic)

- **`iocs`**: Unique on `(ioc_type, value)`. Stores normalized indicator, `threat_score`, `severity`, `confidence`, `score_breakdown` (JSON), `enrichment` (JSON), `tags` (JSON), `observation_count`, `first_seen`, `last_seen`, `ingested_at`, `updated_at`.
- **`ioc_sources`**: Unique on `(ioc_id, source_name)`. Tracks per-source attribution, sanitized `raw_indicator`, `source_url`, `source_ref`, `confidence`, `reported_at`, `ingested_at`, `last_observed_at`.
- **`ingestion_runs`**: Audit log of feed runs (`source_name`, `status`, `records_fetched`, `records_valid`, `records_malformed`, `records_new`, `records_deduplicated`, `error_message`).

## Security & Operational Controls

- **Authentication**: Write/ingestion endpoints require `X-API-Key` validated with `hmac.compare_digest` (fails closed with `503` in `production` if `API_KEY` is unset). Key material is never logged.
- **Rate Limiting**: Per-client-IP fixed/sliding window (`RateLimitMiddleware`) backed by Redis `INCR`/`EXPIRE` with in-memory fallback; `/health` and `/ready` are exempt.
- **CORS**: Restricted to `CORS_ALLOWED_ORIGINS` (`allow_credentials=False`, `GET/POST/OPTIONS`).
- **Container Hardening**: Runs as non-root `appuser` (`uid=1000`), executes `alembic upgrade head` on startup, and exposes `/health` (liveness) and `/ready` (PostgreSQL + migrated schema readiness).
