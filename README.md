# IOC-Engine

A locally deployable Threat Intelligence MVP for ingesting, normalizing, deduplicating, enriching, and searching Indicators of Compromise (IOCs).

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full system diagram, schema details, and security controls.

- **API & Dashboard (`app/main.py`)**: FastAPI backend serving REST endpoints (`/api/v1/...`), OpenAPI docs (`/docs`), and a built-in web dashboard (`/`).
- **PostgreSQL (`app/models.py`, `app/services/repository.py`)**: Persistent storage for normalized IOCs (`iocs`), multi-source attributions (`ioc_sources`), and ingestion audit logs (`ingestion_runs`).
- **Redis (`app/services/dedup.py`)**: TTL-backed `(source_name, ioc_type, value)` deduplication cache that fast-paths duplicate observations from the same source without dropping legitimate multi-source attributions, and safely falls back to PostgreSQL if unavailable.
- **Extractor & Normalizer (`app/services/normalizer.py`)**: Refangs defanged indicators (`hxxps://`, `[.]`), validates IPs (filtering private/loopback ranges by default), IDNA-normalizes domains, canonicalizes URLs, and validates MD5/SHA1/SHA256/CVE formats.
- **Transparent Threat Scoring (`app/services/enrichment.py`)**: Deterministic 0–100 scoring with a per-rule audit breakdown (`score_breakdown`) covering source credibility, multi-source corroboration, reporter confidence, recency/staleness decay, high-risk tags, observation frequency, and structural URL/domain heuristics.
- **Public Threat Feeds (`app/services/feeds/`)**:
  - `feodo_tracker` — Abuse.ch Feodo Tracker recommended botnet C2 IP blocklist (JSON)
  - `urlhaus` — Abuse.ch URLhaus v2 authenticated recent malicious URLs export (`https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv`; requires free `URLHAUS_AUTH_KEY` env var and enforces the provider's 5-minute minimum download interval; marked `unconfigured` when unset)
  - `cisa_kev` — CISA Known Exploited Vulnerabilities catalog (JSON)
  - `emerging_threats` — Proofpoint Emerging Threats compromised IP blocklist (TXT)

All feed connectors handle timeouts, HTTP 429 `Retry-After` rate limits, exponential backoff retries on 5xx/transport errors, and malformed records without aborting ingestion.

## Quick Start (Docker Compose)

1. Configure environment (optional — `docker-compose.yml` provides local dev defaults):

```bash
cp .env.example .env
```

2. Start PostgreSQL, Redis, and the FastAPI application (Alembic runs `alembic upgrade head` automatically on startup without wiping existing volumes):

```bash
docker compose up -d --build
```

3. Verify liveness and readiness:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/ready
```

4. Open the dashboard in your browser at `http://localhost:8000/` (or API docs at `http://localhost:8000/docs`).

## Authentication, Rate Limiting & CORS

- **Write & Ingestion Endpoints** (`POST /api/v1/iocs`, `POST /api/v1/iocs/extract`, `POST /api/v1/iocs/{ioc_id}/enrich`, `POST /api/v1/feeds/ingest`) require the `X-API-Key` header when `API_KEY` is configured (checked with constant-time `hmac.compare_digest`). In `APP_ENV=production`, write endpoints fail closed (`503`) if `API_KEY` is unset.
- **Public Health Endpoints** (`/health`, `/ready`) and read endpoints (`GET /api/v1/...`) do not require `X-API-Key`; `/health` and `/ready` are also exempt from rate limiting.
- **Local Development**: `.env.example` sets `API_KEY=dev-local-api-key` (and `docker-compose.yml` defaults to `ioc-engine-local-dev-key`). Enter the key in the dashboard's `X-API-Key` field (stored only in browser `sessionStorage`) or pass `-H "X-API-Key: dev-local-api-key"` with `curl`.
- **Rate Limiting & CORS**: Configured via `RATE_LIMIT_ENABLED`, `RATE_LIMIT_REQUESTS_PER_MINUTE` (default `120`), and `CORS_ALLOWED_ORIGINS` (default `["http://localhost:8000","http://127.0.0.1:8000"]`).

## Database Migrations (Alembic)

Schema management is handled by Alembic (`alembic/`). Production startup does **not** call `Base.metadata.create_all()`.

```bash
# Apply migrations to a fresh or existing database
.venv/Scripts/alembic.exe upgrade head

# If upgrading an existing un-versioned volume created before Alembic was added:
.venv/Scripts/alembic.exe stamp head
```

## Local Development (without Docker for the app)

```bash
cp .env.example .env
uv venv .venv
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
docker compose up -d postgres redis
.venv/Scripts/uvicorn.exe app.main:app --reload
```

## API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Threat Intelligence Dashboard UI |
| `GET` | `/health` | Public liveness & dependency health check (`503` if PostgreSQL unavailable) |
| `GET` | `/ready` | Public readiness check verifying PostgreSQL + migrated schema |
| `GET` | `/api/v1/iocs` | Searchable, filterable, paginated IOC list (`q`, `ioc_type`, `severity`, `source`, `min_score`, `max_score`, `tag`, `is_active`, `sort_by`, `sort_order`, `page`, `page_size`) |
| `GET` | `/api/v1/iocs/{ioc_id}` | Full IOC details, source attributions, enrichment, and score breakdown |
| `POST` | `/api/v1/iocs` | Batch ingest IOCs with normalization, deduplication, and scoring |
| `POST` | `/api/v1/iocs/extract` | Safely extract (and optionally ingest) IOCs from raw/defanged text |
| `POST` | `/api/v1/iocs/{ioc_id}/enrich` | Recompute enrichment and threat score for an IOC |
| `GET` | `/api/v1/feeds` | List configured public threat intelligence feeds |
| `POST` | `/api/v1/feeds/ingest` | Trigger ingestion from all or selected public feeds (`sources`, `max_records`) |
| `GET` | `/api/v1/feeds/runs` | Paginated feed ingestion audit history |
| `GET` | `/api/v1/stats` | Aggregated counts by severity, type, source, recent runs, and top threats |

## Verification & Testing

```bash
.venv/Scripts/ruff.exe check app tests alembic
.venv/Scripts/mypy.exe app tests
npx --yes pyright
.venv/Scripts/pytest.exe -v
docker compose config --quiet
```

Live PostgreSQL/Redis integration tests in `tests/test_live_postgres_redis.py` automatically run when PostgreSQL (`localhost:5433` or `POSTGRES_TEST_URL`) and Redis (`localhost:6380` or `REDIS_TEST_URL`) are reachable.

## Known Limitations

- **URLhaus v2 live key:** Live unmocked downloads from `urlhaus-api.abuse.ch` require a free `URLHAUS_AUTH_KEY`; without it, URLhaus is marked `unconfigured` while `feodo_tracker`, `cisa_kev`, and `emerging_threats` continue operating normally.
- **Single-node MVP:** Rate-limiting fallback and feed scheduling are single-process; no distributed message broker or Kubernetes manifests are included by design.
- **Local enrichment only:** Threat scoring is deterministic and local (zero paid third-party enrichment APIs).
