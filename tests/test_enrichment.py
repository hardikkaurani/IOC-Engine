from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.services.enrichment import build_local_enrichment, compute_threat_score


def test_scoring_transparent_breakdown_and_severity() -> None:
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    enrichment = build_local_enrichment("url", "http://185.220.101.1:8080/bin.sh", ["c2", "botnet"])
    assert "raw_ip_in_url" in enrichment["indicators"]
    assert "non_standard_port" in enrichment["indicators"]

    score, severity, breakdown = compute_threat_score(
        ioc_type="url",
        sources=["feodo_tracker", "urlhaus"],
        confidence=90,
        observation_count=5,
        tags=["c2", "botnet"],
        last_seen=now - timedelta(hours=2),
        enrichment=enrichment,
        now=now,
    )

    assert 80 <= score <= 100
    assert severity == "critical"
    rule_names = {entry["rule"] for entry in breakdown}
    assert "source_credibility" in rule_names
    assert "multi_source_corroboration" in rule_names
    assert "high_risk_tags" in rule_names
    assert "structural_raw_ip_url" in rule_names


def test_scoring_staleness_decay() -> None:
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    enrichment = build_local_enrichment("ip", "8.8.8.8", [])
    score, severity, breakdown = compute_threat_score(
        ioc_type="ip",
        sources=["manual"],
        confidence=40,
        observation_count=1,
        tags=[],
        last_seen=now - timedelta(days=180),
        enrichment=enrichment,
        now=now,
    )
    assert score < 35
    assert severity == "low"
    assert any(r["rule"] == "staleness_decay" and r["points"] < 0 for r in breakdown)
