"""Add scan progress and phase fields.

Revision ID: 008_scan_progress
Revises: 007_asset_finding_mapping
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "008_scan_progress"
down_revision = "007_asset_finding_mapping"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("progress", sa.Integer(), nullable=False, server_default="10"))
    op.add_column("scan_jobs", sa.Column("phase", sa.String(length=100), nullable=True))
    op.execute("UPDATE scan_jobs SET progress = CASE WHEN status = 'completed' THEN 100 WHEN status = 'failed' THEN 100 WHEN status = 'running' THEN 35 ELSE 10 END")
    op.execute("UPDATE scan_jobs SET phase = CASE WHEN status = 'completed' THEN 'Completed' WHEN status = 'failed' THEN 'Scan failed' WHEN status = 'running' THEN 'Nmap discovery in progress' ELSE 'Queued' END")


def downgrade() -> None:
    op.drop_column("scan_jobs", "phase")
    op.drop_column("scan_jobs", "progress")
