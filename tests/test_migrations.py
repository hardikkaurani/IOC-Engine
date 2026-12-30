from __future__ import annotations

import sqlite3
from pathlib import Path

from alembic.config import Config

from alembic import command
from app.config import get_settings


def test_alembic_initial_migration_creates_and_preserves_data(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_test.db"
    settings = get_settings()
    orig_db_url = settings.database_url
    settings.database_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    try:
        cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_file)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"iocs", "ioc_sources", "ingestion_runs", "alembic_version"}.issubset(tables)

        # Insert a record and re-run upgrade head to verify existing data is preserved
        conn.execute(
            """
            INSERT INTO iocs (
                ioc_type, value, threat_score, severity, confidence,
                score_breakdown, enrichment, tags, observation_count,
                is_active, first_seen, last_seen, ingested_at, updated_at
            ) VALUES (
                'ip', '45.155.205.91', 70, 'high', 90,
                '[]', '{}', '[]', 1,
                1, '2026-12-31T00:00:00Z', '2026-12-31T00:00:00Z',
                '2026-12-31T00:00:00Z', '2026-12-31T00:00:00Z'
            )
            """
        )
        conn.commit()
        conn.close()

        command.upgrade(cfg, "head")

        conn2 = sqlite3.connect(db_file)
        count = conn2.execute("SELECT COUNT(*) FROM iocs WHERE value='45.155.205.91'").fetchone()[0]
        conn2.close()
        assert count == 1
    finally:
        settings.database_url = orig_db_url
