"""Store raw Nmap XML results on scan jobs.

Revision ID: 003_scan_results
Revises: 002_scan_management
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "003_scan_results"
down_revision = "002_scan_management"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("result_xml", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_jobs", "result_xml")