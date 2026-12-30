# IOC-Engine v1.0.0 Release Notes

## Highlights

- **Threat Intelligence Ingestion**: Resilient connectors for Abuse.ch Feodo Tracker, Abuse.ch URLhaus, CISA KEV, and Proofpoint Emerging Threats with timeout handling, HTTP 429 `Retry-After` support, exponential backoff, and malformed-record isolation.
- **Safe Extraction & Normalization**: Refangs defanged indicators (`hxxps://`, `[.]`), validates IPv4/IPv6 (excluding private/loopback/multicast ranges by default), IDNA/punycode domains, URLs (stripping embedded credentials), MD5/SHA1/SHA256 hashes, and CVEs.
- **Redis-Assisted Deduplication & PostgreSQL Persistence**: Atomic `(source_name, ioc_type, value)` deduplication in Redis with automatic PostgreSQL fallback, savepoint-protected concurrent upserts, and multi-source attribution.
- **Transparent Threat Scoring**: Deterministic 0–100 scoring with per-rule audit breakdowns (`score_breakdown`) and local structural enrichment.
- **Searchable API & Dashboard**: FastAPI REST API (`/api/v1/iocs`, `/api/v1/feeds`, `/api/v1/stats`, `/health`, `/ready`) and dark-mode Threat Intelligence Dashboard (`/`).
- **Security & Operations**: Constant-time `X-API-Key` authentication on write endpoints, Redis-backed rate limiting, restricted CORS, Alembic database migrations (`20261231_0001`), non-root Docker execution, and Docker Compose deployment.

## Known Upstream Note

- Abuse.ch URLhaus public CSV downloads (`/downloads/csv_recent/`) currently return `HTTP 410`; `run_feed_ingestion` isolates this failure cleanly without interrupting other feeds.
