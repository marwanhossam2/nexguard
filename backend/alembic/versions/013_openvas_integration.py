"""Add OpenVAS integration fields.

Revision ID: 013_openvas_integration
Revises: 012_pentest_management
Create Date: 2026-11-18 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "013_openvas_integration"
down_revision = "012_pentest_management"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_jobs", sa.Column("external_task_id", sa.String(length=100), nullable=True)
    )
    op.add_column(
        "scan_jobs",
        sa.Column("external_report_id", sa.String(length=100), nullable=True),
    )

    # OpenVAS findings are not derived from a single port observation.
    op.alter_column(
        "security_findings",
        "observation_id",
        existing_type=sa.Integer(),
        nullable=True,
    )
    op.alter_column(
        "security_findings",
        "cve",
        existing_type=sa.String(length=50),
        type_=sa.Text(),
        existing_nullable=True,
    )
    op.add_column(
        "security_findings", sa.Column("cvss_score", sa.Float(), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("security_findings", "cvss_score")
    op.alter_column(
        "security_findings",
        "cve",
        existing_type=sa.Text(),
        type_=sa.String(length=50),
        existing_nullable=True,
    )
    # Findings without an observation cannot satisfy the old constraint.
    op.execute("DELETE FROM security_findings WHERE observation_id IS NULL")
    op.alter_column(
        "security_findings",
        "observation_id",
        existing_type=sa.Integer(),
        nullable=False,
    )
    op.drop_column("scan_jobs", "external_report_id")
    op.drop_column("scan_jobs", "external_task_id")
