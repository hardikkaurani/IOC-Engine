from __future__ import annotations

import httpx

from app.schemas import IOCIngestItem, IOCType
from app.services.feeds.base import BaseThreatFeed, ParsedFeedBatch, parse_iso_datetime


class CisaKevFeed(BaseThreatFeed):
    name = "cisa_kev"
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    description = "CISA Known Exploited Vulnerabilities (KEV) catalog"

    def parse_response(self, response: httpx.Response, max_records: int) -> ParsedFeedBatch:
        try:
            payload = response.json()
        except ValueError:
            return ParsedFeedBatch(items=[], total_raw=1, malformed_count=1)

        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            return ParsedFeedBatch(items=[], total_raw=1, malformed_count=1)

        vulns = payload["vulnerabilities"]
        # Sort newest first by dateAdded when available so recent CVEs are prioritized within max_records
        sorted_vulns = sorted(
            [v for v in vulns if isinstance(v, dict)],
            key=lambda v: str(v.get("dateAdded") or ""),
            reverse=True,
        )[:max_records]
        malformed = sum(1 for v in vulns[:max_records] if not isinstance(v, dict))

        items: list[IOCIngestItem] = []
        for row in sorted_vulns:
            cve_id = row.get("cveID")
            if not isinstance(cve_id, str) or not cve_id.strip():
                malformed += 1
                continue

            tags = ["known_exploited", "exploit"]
            if str(row.get("knownRansomwareCampaignUse") or "").strip().lower() == "known":
                tags.append("ransomware")
            vendor = str(row.get("vendorProject") or "").strip()
            product = str(row.get("product") or "").strip()
            if vendor:
                tags.append(vendor.lower().replace(" ", "_"))

            items.append(
                IOCIngestItem(
                    raw_value=cve_id.strip(),
                    ioc_type=IOCType.CVE,
                    source_name=self.name,
                    source_url=self.url,
                    source_ref=cve_id.strip(),
                    description=str(
                        row.get("vulnerabilityName") or row.get("shortDescription") or ""
                    ).strip(),
                    confidence=95,
                    tags=tags,
                    reported_at=parse_iso_datetime(row.get("dateAdded")),
                    extra_metadata={
                        "vendor": vendor,
                        "product": product,
                        "due_date": row.get("dueDate"),
                        "ransomware_use": row.get("knownRansomwareCampaignUse"),
                    },
                )
            )

        return ParsedFeedBatch(
            items=items,
            total_raw=len(sorted_vulns) + malformed,
            malformed_count=malformed,
        )
