"""Add normalized security findings.

Revision ID: 005_security_findings
Revises: 004_scan_observations
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "005_security_findings"
down_revision = "004_scan_observations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_findings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("scan_job_id", sa.Integer(), nullable=False),
        sa.Column("observation_id", sa.Integer(), nullable=False),
        sa.Column("finding_type", sa.String(length=50), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=50), nullable=False),
        sa.Column("confidence", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=50), nullable=False),
        sa.Column("source", sa.String(length=50), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("cve", sa.String(length=50), nullable=True),
        sa.Column("cwe", sa.String(length=50), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"]),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"]),
        sa.ForeignKeyConstraint(["observation_id"], ["scan_observations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("observation_id", name="uq_security_findings_observation_id"),
    )
    op.create_index("ix_security_findings_id", "security_findings", ["id"])
    op.create_index("ix_security_findings_tenant_id", "security_findings", ["tenant_id"])
    op.create_index("ix_security_findings_scan_job_id", "security_findings", ["scan_job_id"])
    op.create_index("ix_security_findings_observation_id", "security_findings", ["observation_id"])


def downgrade() -> None:
    op.drop_table("security_findings")