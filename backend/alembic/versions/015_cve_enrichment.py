"""Add local-first CVE, CVSS, EPSS, and CISA KEV enrichment tables and columns.

Revision ID: 015_cve_enrichment
Revises: 014_nipe_integration
Create Date: 2026-12-16 00:05:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "015_cve_enrichment"
down_revision = "014_nipe_integration"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cve_cache",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("lookup_key", sa.String(length=255), nullable=False, unique=True),
        sa.Column("cves_json", sa.JSON(), nullable=False),
        sa.Column("max_cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_vector", sa.String(length=150), nullable=True),
        sa.Column("max_epss_score", sa.Float(), nullable=True),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_cve_cache_lookup_key", "cve_cache", ["lookup_key"])

    op.add_column(
        "scan_observations",
        sa.Column("cpe", sa.String(length=255), nullable=True),
    )

    op.add_column(
        "security_findings",
        sa.Column("cpe", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("cve_ids", sa.JSON(), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("max_cvss_score", sa.Float(), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("cvss_vector", sa.String(length=150), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("max_epss_score", sa.Float(), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_index(
        "ix_security_findings_max_cvss_score", "security_findings", ["max_cvss_score"]
    )
    op.create_index("ix_security_findings_is_kev", "security_findings", ["is_kev"])


def downgrade() -> None:
    op.drop_index("ix_security_findings_is_kev", table_name="security_findings")
    op.drop_index("ix_security_findings_max_cvss_score", table_name="security_findings")
    op.drop_column("security_findings", "is_kev")
    op.drop_column("security_findings", "max_epss_score")
    op.drop_column("security_findings", "cvss_vector")
    op.drop_column("security_findings", "max_cvss_score")
    op.drop_column("security_findings", "cve_ids")
    op.drop_column("security_findings", "cpe")
    op.drop_column("scan_observations", "cpe")
    op.drop_index("ix_cve_cache_lookup_key", table_name="cve_cache")
    op.drop_table("cve_cache")
