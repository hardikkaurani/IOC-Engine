# IOC-Engine v1.0.0 Release Notes

## Highlights

- **Threat Intelligence Ingestion**: Resilient connectors for Abuse.ch Feodo Tracker, Abuse.ch URLhaus, CISA KEV, and Proofpoint Emerging Threats with timeout handling, HTTP 429 `Retry-After` support, exponential backoff, and malformed-record isolation.
- **Safe Extraction & Normalization**: Refangs defanged indicators (`hxxps://`, `[.]`), validates IPv4/IPv6 (excluding private/loopback/multicast ranges by default), IDNA/punycode domains, URLs (stripping embedded credentials), MD5/SHA1/SHA256 hashes, and CVEs.
- **Redis-Assisted Deduplication & PostgreSQL Persistence**: Atomic `(source_name, ioc_type, value)` deduplication in Redis with automatic PostgreSQL fallback, savepoint-protected concurrent upserts, and multi-source attribution.
- **Transparent Threat Scoring**: Deterministic 0–100 scoring with per-rule audit breakdowns (`score_breakdown`) and local structural enrichment.
- **Searchable API & Dashboard**: FastAPI REST API (`/api/v1/iocs`, `/api/v1/feeds`, `/api/v1/stats`, `/health`, `/ready`) and dark-mode Threat Intelligence Dashboard (`/`).
- **Security & Operations**: Constant-time `X-API-Key` authentication on write endpoints, Redis-backed rate limiting, restricted CORS, Alembic database migrations (`20261231_0001`), non-root Docker execution, and Docker Compose deployment.

## Known Upstream & Verification Notes

- **URLhaus v2 Export**: Uses the official authenticated URLhaus v2 export (`https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv`) with `URLHAUS_AUTH_KEY`, `[REDACTED]` secret masking, and a 5-minute minimum download interval. When `URLHAUS_AUTH_KEY` is unset, `urlhaus` is marked `unconfigured` while other feeds continue operating normally. Live unmocked URLhaus ingestion was not executed in release verification (it requires `URLHAUS_AUTH_KEY`); authenticated download, `401` secret redaction, `429` retry, and cooldown behaviour are verified via `respx`-mocked tests.
