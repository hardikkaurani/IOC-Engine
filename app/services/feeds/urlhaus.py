from __future__ import annotations

import csv
import io

import httpx

from app.config import get_settings
from app.schemas import IOCIngestItem, IOCType
from app.services.feeds.base import BaseThreatFeed, ParsedFeedBatch, parse_iso_datetime


class URLhausFeed(BaseThreatFeed):
    name = "urlhaus"
    url = "https://urlhaus-api.abuse.ch/v2/files/exports/[REDACTED]/recent.csv"
    description = "Abuse.ch URLhaus v2 authenticated recent malicious URLs export"

    def is_configured(self) -> bool:
        return bool(get_settings().urlhaus_auth_key.strip())

    def get_fetch_url(self) -> str:
        key = get_settings().urlhaus_auth_key.strip()
        if not key:
            raise ValueError("URLHAUS_AUTH_KEY is not configured")
        return f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"

    def parse_response(self, response: httpx.Response, max_records: int) -> ParsedFeedBatch:
        lines = [
            line
            for line in response.text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if not lines:
            return ParsedFeedBatch(items=[], total_raw=0, malformed_count=0)

        reader = csv.reader(io.StringIO("\n".join(lines)))
        items: list[IOCIngestItem] = []
        malformed = 0
        total_raw = 0

        for idx, row in enumerate(reader):
            # Skip optional CSV header row without counting as malformed
            if idx == 0 and len(row) >= 3 and row[0].strip().lower() == "id" and row[2].strip().lower() == "url":
                continue
            if total_raw >= max_records:
                break
            total_raw += 1
            # Official URLhaus CSV columns:
            # 0:id, 1:dateadded, 2:url, 3:url_status, 4:last_online, 5:threat, 6:tags, 7:urlhaus_link, 8:reporter
            if len(row) < 6:
                malformed += 1
                continue
            url_val = row[2].strip()
            if not url_val or not url_val.lower().startswith(("http://", "https://", "ftp://")):
                malformed += 1
                continue

            threat = row[5].strip() or "malware_download"
            raw_tags = [
                t.strip()
                for t in (row[6].split(",") if len(row) > 6 else [])
                if t.strip() and t.strip().lower() != "none"
            ]
            tags = ["malware", threat.lower(), *raw_tags]
            status = row[3].strip().lower()
            reported_at = parse_iso_datetime(row[1])

            items.append(
                IOCIngestItem(
                    raw_value=url_val,
                    ioc_type=IOCType.URL,
                    source_name=self.name,
                    source_url=row[7].strip() if len(row) > 7 and row[7].strip() else self.url,
                    source_ref=row[0].strip(),
                    description=f"URLhaus {threat} ({status or 'reported'})",
                    confidence=85 if status == "online" else 70,
                    tags=tags,
                    reported_at=reported_at,
                    extra_metadata={
                        "url_status": status,
                        "threat": threat,
                        "reporter": row[8].strip() if len(row) > 8 else None,
                    },
                )
            )

        return ParsedFeedBatch(items=items, total_raw=total_raw, malformed_count=malformed)
