from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from app.schemas import IOCType, Severity

SOURCE_BASE_WEIGHTS: dict[str, int] = {
    "cisa_kev": 45,
    "feodo_tracker": 40,
    "urlhaus": 35,
    "emerging_threats": 30,
    "manual_extract": 20,
    "manual": 20,
}

HIGH_RISK_TAGS: dict[str, int] = {
    "ransomware": 15,
    "c2": 15,
    "botnet": 12,
    "exploit": 12,
    "known_exploited": 15,
    "malware": 10,
    "phishing": 10,
    "trojan": 10,
    "loader": 8,
    "stealer": 10,
}

SUSPICIOUS_TLDS = {
    "top", "xyz", "ru", "tk", "pw", "cc", "club", "icu", "buzz", "click", "gq", "ml", "cf",
}


def build_local_enrichment(ioc_type: str, value: str, tags: list[str]) -> dict[str, Any]:
    """Generate deterministic local enrichment attributes without external paid APIs."""
    enrichment: dict[str, Any] = {"ioc_type": ioc_type, "indicators": []}

    if ioc_type == IOCType.IP:
        ip_obj = ipaddress.ip_address(value)
        enrichment["ip_version"] = ip_obj.version
        enrichment["is_global"] = ip_obj.is_global
        enrichment["is_private"] = ip_obj.is_private
    elif ioc_type == IOCType.URL:
        parsed = urlparse(value)
        enrichment["scheme"] = parsed.scheme
        enrichment["host"] = parsed.hostname
        enrichment["port"] = parsed.port
        enrichment["path_depth"] = len([p for p in parsed.path.split("/") if p])
        if parsed.hostname:
            try:
                ipaddress.ip_address(parsed.hostname)
                enrichment["uses_raw_ip"] = True
                enrichment["indicators"].append("raw_ip_in_url")
            except ValueError:
                enrichment["uses_raw_ip"] = False
                tld = parsed.hostname.rsplit(".", 1)[-1].lower()
                if tld in SUSPICIOUS_TLDS:
                    enrichment["suspicious_tld"] = tld
                    enrichment["indicators"].append("suspicious_tld")
        if parsed.port and parsed.port not in (80, 443):
            enrichment["indicators"].append("non_standard_port")
    elif ioc_type == IOCType.DOMAIN:
        labels = value.split(".")
        enrichment["subdomain_depth"] = max(0, len(labels) - 2)
        tld = labels[-1].lower()
        enrichment["tld"] = tld
        if tld in SUSPICIOUS_TLDS:
            enrichment["indicators"].append("suspicious_tld")
        if len(value) > 40:
            enrichment["indicators"].append("long_domain")
    elif ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        enrichment["hash_algorithm"] = ioc_type.upper()
        enrichment["bit_length"] = {"md5": 128, "sha1": 160, "sha256": 256}[ioc_type]
    elif ioc_type == IOCType.CVE:
        parts = value.split("-")
        if len(parts) >= 2 and parts[1].isdigit():
            enrichment["cve_year"] = int(parts[1])

    if tags:
        enrichment["tag_count"] = len(tags)

    return enrichment


def compute_threat_score(
    *,
    ioc_type: str,
    sources: list[str],
    confidence: int,
    observation_count: int,
    tags: list[str],
    last_seen: datetime,
    enrichment: dict[str, Any],
    now: datetime | None = None,
) -> tuple[int, str, list[dict[str, Any]]]:
    """Compute a transparent 0-100 threat score with an auditable rule breakdown."""
    now_dt = now or datetime.now(UTC)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=UTC)

    breakdown: list[dict[str, Any]] = []
    total = 0

    def _add(rule: str, points: int, reason: str) -> None:
        nonlocal total
        if points == 0:
            return
        total += points
        breakdown.append({"rule": rule, "points": points, "reason": reason})

    # 1. Primary source credibility weight (highest-weighted source)
    unique_sources = sorted({s.lower() for s in sources if s})
    if unique_sources:
        best_source = max(unique_sources, key=lambda s: SOURCE_BASE_WEIGHTS.get(s, 20))
        base_pts = SOURCE_BASE_WEIGHTS.get(best_source, 20)
        _add("source_credibility", base_pts, f"Reported by primary feed '{best_source}'")

    # 2. Multi-source corroboration
    if len(unique_sources) > 1:
        extra = min(30, (len(unique_sources) - 1) * 15)
        _add(
            "multi_source_corroboration",
            extra,
            f"Corroborated across {len(unique_sources)} distinct sources",
        )

    # 3. Confidence contribution (up to +15)
    conf_pts = round((max(0, min(100, confidence)) / 100) * 15)
    _add("reporter_confidence", conf_pts, f"Reporter confidence {confidence}%")

    # 4. Recency / temporal decay
    age_days = max(0.0, (now_dt - last_seen).total_seconds() / 86400.0)
    if age_days <= 1.0:
        _add("recency_24h", 15, "Observed within the last 24 hours")
    elif age_days <= 7.0:
        _add("recency_7d", 10, "Observed within the last 7 days")
    elif age_days <= 30.0:
        _add("recency_30d", 5, "Observed within the last 30 days")
    elif age_days > 90.0:
        _add("staleness_decay", -15, f"Last seen {int(age_days)} days ago (>90d decay)")

    # 5. High-risk tag bonus (cap at +20)
    lowered_tags = {t.lower().strip() for t in tags if t}
    matched_tag_pts = 0
    matched_tags: list[str] = []
    for tag, pts in HIGH_RISK_TAGS.items():
        if any(tag in t for t in lowered_tags):
            matched_tag_pts += pts
            matched_tags.append(tag)
    if matched_tag_pts > 0:
        capped = min(20, matched_tag_pts)
        _add(
            "high_risk_tags",
            capped,
            f"High-risk threat tags matched: {', '.join(sorted(matched_tags))}",
        )

    # 6. Observation frequency
    if observation_count >= 10:
        _add("high_observation_frequency", 10, f"Observed {observation_count} times")
    elif observation_count >= 3:
        _add("repeated_observation", 5, f"Observed {observation_count} times")

    # 7. Structural heuristics from local enrichment
    indicators = enrichment.get("indicators", [])
    if "raw_ip_in_url" in indicators:
        _add("structural_raw_ip_url", 8, "URL uses a raw IP address instead of a domain")
    if "non_standard_port" in indicators:
        _add("structural_non_standard_port", 5, "URL uses a non-standard port")
    if "suspicious_tld" in indicators:
        _add("structural_suspicious_tld", 5, "Indicator uses a high-abuse TLD")

    clamped = max(0, min(100, total))
    if clamped >= 80:
        severity = Severity.CRITICAL.value
    elif clamped >= 60:
        severity = Severity.HIGH.value
    elif clamped >= 35:
        severity = Severity.MEDIUM.value
    else:
        severity = Severity.LOW.value

    return clamped, severity, breakdown
