"""Initial IOC-Engine schema.

Revision ID: 20261231_0001
Revises:
Create Date: 2026-12-31 00:35:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "20261231_0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "iocs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ioc_type", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("threat_score", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("score_breakdown", sa.JSON(), nullable=False),
        sa.Column("enrichment", sa.JSON(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("observation_count", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ioc_type", "value", name="uq_ioc_type_value"),
    )
    op.create_index("ix_iocs_ioc_type", "iocs", ["ioc_type"], unique=False)
    op.create_index("ix_iocs_is_active", "iocs", ["is_active"], unique=False)
    op.create_index("ix_iocs_last_seen", "iocs", ["last_seen"], unique=False)
    op.create_index("ix_iocs_severity", "iocs", ["severity"], unique=False)
    op.create_index("ix_iocs_severity_last_seen", "iocs", ["severity", "last_seen"], unique=False)
    op.create_index("ix_iocs_threat_score", "iocs", ["threat_score"], unique=False)
    op.create_index("ix_iocs_type_score", "iocs", ["ioc_type", "threat_score"], unique=False)
    op.create_index("ix_iocs_value", "iocs", ["value"], unique=False)

    op.create_table(
        "ioc_sources",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ioc_id", sa.Integer(), nullable=False),
        sa.Column("source_name", sa.String(length=64), nullable=False),
        sa.Column("source_url", sa.String(length=1024), nullable=True),
        sa.Column("source_ref", sa.String(length=256), nullable=True),
        sa.Column("raw_indicator", sa.String(length=2048), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["ioc_id"], ["iocs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ioc_id", "source_name", name="uq_ioc_source_name"),
    )
    op.create_index("ix_ioc_sources_ioc_id", "ioc_sources", ["ioc_id"], unique=False)
    op.create_index("ix_ioc_sources_source_name", "ioc_sources", ["source_name"], unique=False)

    op.create_table(
        "ingestion_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source_name", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records_fetched", sa.Integer(), nullable=False),
        sa.Column("records_valid", sa.Integer(), nullable=False),
        sa.Column("records_malformed", sa.Integer(), nullable=False),
        sa.Column("records_new", sa.Integer(), nullable=False),
        sa.Column("records_deduplicated", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ingestion_runs_source_name", "ingestion_runs", ["source_name"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_ingestion_runs_source_name", table_name="ingestion_runs")
    op.drop_table("ingestion_runs")
    op.drop_index("ix_ioc_sources_source_name", table_name="ioc_sources")
    op.drop_index("ix_ioc_sources_ioc_id", table_name="ioc_sources")
    op.drop_table("ioc_sources")
    op.drop_index("ix_iocs_value", table_name="iocs")
    op.drop_index("ix_iocs_type_score", table_name="iocs")
    op.drop_index("ix_iocs_threat_score", table_name="iocs")
    op.drop_index("ix_iocs_severity_last_seen", table_name="iocs")
    op.drop_index("ix_iocs_severity", table_name="iocs")
    op.drop_index("ix_iocs_last_seen", table_name="iocs")
    op.drop_index("ix_iocs_is_active", table_name="iocs")
    op.drop_index("ix_iocs_ioc_type", table_name="iocs")
    op.drop_table("iocs")
