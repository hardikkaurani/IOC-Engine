from __future__ import annotations

import httpx

from app.schemas import IOCIngestItem, IOCType
from app.services.feeds.base import BaseThreatFeed, ParsedFeedBatch, parse_iso_datetime


class FeodoTrackerFeed(BaseThreatFeed):
    name = "feodo_tracker"
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    description = "Abuse.ch Feodo Tracker recommended botnet C2 IP blocklist"

    def parse_response(self, response: httpx.Response, max_records: int) -> ParsedFeedBatch:
        try:
            payload = response.json()
        except ValueError:
            return ParsedFeedBatch(items=[], total_raw=1, malformed_count=1)

        if not isinstance(payload, list):
            return ParsedFeedBatch(items=[], total_raw=1, malformed_count=1)

        items: list[IOCIngestItem] = []
        malformed = 0
        sliced = payload[:max_records]

        for row in sliced:
            if not isinstance(row, dict):
                malformed += 1
                continue
            ip_addr = row.get("ip_address")
            if not isinstance(ip_addr, str) or not ip_addr.strip():
                malformed += 1
                continue

            malware = str(row.get("malware") or "botnet").strip()
            status = str(row.get("status") or "").strip().lower()
            tags = ["c2", "botnet"]
            if malware:
                tags.append(malware.lower())
            if status == "online":
                tags.append("active_c2")

            reported_at = parse_iso_datetime(
                row.get("last_online") or row.get("first_seen") or row.get("first_seen_utc")
            )
            items.append(
                IOCIngestItem(
                    raw_value=ip_addr.strip(),
                    ioc_type=IOCType.IP,
                    source_name=self.name,
                    source_url=self.url,
                    source_ref=str(row.get("as_number") or ""),
                    description=f"Feodo Tracker {malware} C2 ({status or 'listed'})",
                    confidence=90 if status == "online" else 75,
                    tags=tags,
                    reported_at=reported_at,
                    extra_metadata={
                        "port": row.get("port"),
                        "country": row.get("country"),
                        "as_name": row.get("as_name"),
                        "hostname": row.get("hostname"),
                        "malware": malware,
                    },
                )
            )

        return ParsedFeedBatch(items=items, total_raw=len(sliced), malformed_count=malformed)
