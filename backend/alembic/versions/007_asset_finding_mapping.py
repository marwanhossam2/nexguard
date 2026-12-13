"""Add deterministic asset-to-finding mapping fields.

Revision ID: 007_asset_finding_mapping
Revises: 006_finding_triage
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "007_asset_finding_mapping"
down_revision = "006_finding_triage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cyber_assets", sa.Column("network_identifier", sa.String(length=255), nullable=True))
    op.create_index("ix_cyber_assets_network_identifier", "cyber_assets", ["network_identifier"])
    op.add_column("security_findings", sa.Column("asset_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_security_findings_asset_id_cyber_assets",
        "security_findings",
        "cyber_assets",
        ["asset_id"],
        ["id"],
    )
    op.create_index("ix_security_findings_asset_id", "security_findings", ["asset_id"])


def downgrade() -> None:
    op.drop_index("ix_security_findings_asset_id", table_name="security_findings")
    op.drop_constraint("fk_security_findings_asset_id_cyber_assets", "security_findings", type_="foreignkey")
    op.drop_column("security_findings", "asset_id")
    op.drop_index("ix_cyber_assets_network_identifier", table_name="cyber_assets")
    op.drop_column("cyber_assets", "network_identifier")
