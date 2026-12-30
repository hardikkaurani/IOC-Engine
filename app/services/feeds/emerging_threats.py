from __future__ import annotations

import httpx

from app.schemas import IOCIngestItem, IOCType
from app.services.feeds.base import BaseThreatFeed, ParsedFeedBatch


class EmergingThreatsFeed(BaseThreatFeed):
    name = "emerging_threats"
    url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    description = "Proofpoint Emerging Threats compromised IP blocklist"

    def parse_response(self, response: httpx.Response, max_records: int) -> ParsedFeedBatch:
        lines = [
            line.strip()
            for line in response.text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        sliced = lines[:max_records]
        items = [
            IOCIngestItem(
                raw_value=line,
                ioc_type=IOCType.IP,
                source_name=self.name,
                source_url=self.url,
                description="Emerging Threats compromised host IP",
                confidence=80,
                tags=["compromised", "blocklist"],
            )
            for line in sliced
        ]
        return ParsedFeedBatch(items=items, total_raw=len(sliced), malformed_count=0)
