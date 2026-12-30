from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "IOC-Engine"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = "postgresql+asyncpg://ioc_user:ioc_pass@localhost:5432/ioc_engine"
    redis_url: str = "redis://localhost:6379/0"
    redis_dedup_ttl_seconds: int = 86400

    # Security & Rate Limiting
    api_key: str = ""
    rate_limit_enabled: bool = True
    rate_limit_requests_per_minute: int = 120
    cors_allowed_origins: list[str] = ["http://localhost:8000", "http://127.0.0.1:8000"]

    feed_request_timeout_seconds: float = 20.0
    feed_max_retries: int = 3
    feed_backoff_base_seconds: float = 1.0
    feed_max_records_per_run: int = 1000
    urlhaus_auth_key: str = ""
    urlhaus_min_interval_seconds: int = 300
    allow_private_ips: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
