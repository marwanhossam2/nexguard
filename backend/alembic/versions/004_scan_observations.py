"""Add normalized scan observations.

Revision ID: 004_scan_observations
Revises: 003_scan_results
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "004_scan_observations"
down_revision = "003_scan_results"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_observations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=20), nullable=True),
        sa.Column("state", sa.String(length=50), nullable=True),
        sa.Column("service", sa.String(length=100), nullable=True),
        sa.Column("product", sa.String(length=255), nullable=True),
        sa.Column("version", sa.String(length=100), nullable=True),
        sa.ForeignKeyConstraint(["job_id"], ["scan_jobs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_observations_id", "scan_observations", ["id"])
    op.create_index("ix_scan_observations_job_id", "scan_observations", ["job_id"])
    op.create_index("ix_scan_observations_host", "scan_observations", ["host"])


def downgrade() -> None:
    op.drop_table("scan_observations")
