from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IOCType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    CVE = "cve"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScoreRuleHit(BaseModel):
    rule: str
    points: int
    reason: str


class IOCSourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_name: str
    source_url: str | None = None
    source_ref: str | None = None
    raw_indicator: str
    description: str | None = None
    confidence: int
    extra_metadata: dict[str, Any] = Field(default_factory=dict)
    reported_at: datetime | None = None
    ingested_at: datetime
    last_observed_at: datetime


class IOCOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ioc_type: str
    value: str
    threat_score: int
    severity: str
    confidence: int
    score_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    enrichment: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    observation_count: int
    is_active: bool
    first_seen: datetime
    last_seen: datetime
    ingested_at: datetime
    updated_at: datetime
    sources: list[IOCSourceOut] = Field(default_factory=list)


class PaginatedIOCsResponse(BaseModel):
    items: list[IOCOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class IOCIngestItem(BaseModel):
    raw_value: str = Field(..., min_length=1, max_length=2048)
    ioc_type: IOCType | None = None
    source_name: str = Field(default="manual", min_length=1, max_length=64)
    source_url: str | None = Field(default=None, max_length=1024)
    source_ref: str | None = Field(default=None, max_length=256)
    description: str | None = None
    confidence: int = Field(default=70, ge=0, le=100)
    tags: list[str] = Field(default_factory=list)
    reported_at: datetime | None = None
    extra_metadata: dict[str, Any] = Field(default_factory=dict)


class IOCBatchCreateRequest(BaseModel):
    items: list[IOCIngestItem] = Field(..., min_length=1, max_length=500)


class IOCBatchCreateResponse(BaseModel):
    submitted: int
    valid: int
    malformed: int
    created: int
    deduplicated: int
    errors: list[str] = Field(default_factory=list)
    items: list[IOCOut] = Field(default_factory=list)


class TextExtractRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=100_000)
    ingest: bool = False
    source_name: str = Field(default="manual_extract", min_length=1, max_length=64)
    tags: list[str] = Field(default_factory=list)


class ExtractedIndicator(BaseModel):
    ioc_type: IOCType
    value: str
    raw_value: str


class TextExtractResponse(BaseModel):
    extracted_count: int
    indicators: list[ExtractedIndicator]
    ingested: IOCBatchCreateResponse | None = None


class FeedIngestRequest(BaseModel):
    sources: list[str] | None = None
    max_records: int | None = Field(default=None, ge=1, le=5000)


class IngestionRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_name: str
    status: str
    started_at: datetime
    finished_at: datetime | None = None
    records_fetched: int
    records_valid: int
    records_malformed: int
    records_new: int
    records_deduplicated: int
    error_message: str | None = None


class PaginatedRunsResponse(BaseModel):
    items: list[IngestionRunOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class StatsResponse(BaseModel):
    total_iocs: int
    active_iocs: int
    total_sources_records: int
    by_severity: dict[str, int]
    by_type: dict[str, int]
    by_source: dict[str, int]
    recent_runs: list[IngestionRunOut]
    top_threats: list[IOCOut]


class HealthResponse(BaseModel):
    status: str
    postgres: str
    redis: str
    version: str = "1.0.0"
