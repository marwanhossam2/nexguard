"""Add NIPE job orchestration and finding verification fields.

Revision ID: 014_nipe_integration
Revises: 013_openvas_integration
Create Date: 2026-12-16 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "014_nipe_integration"
down_revision = "013_openvas_integration"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "nipe_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column(
            "engagement_id",
            sa.Integer(),
            sa.ForeignKey("pentest_engagements.id"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="pending"),
        sa.Column(
            "mode", sa.String(length=50), nullable=False, server_default="network_and_web"
        ),
        sa.Column("scope_hash", sa.String(length=64), nullable=False),
        sa.Column("scope_json", sa.JSON(), nullable=False),
        sa.Column("workspace_path", sa.String(length=500), nullable=True),
        sa.Column("agntx_run_id", sa.String(length=100), nullable=True),
        sa.Column("current_phase", sa.String(length=100), nullable=True),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("active_agents_json", sa.JSON(), nullable=True),
        sa.Column("logs_tail", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("abort_requested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_nipe_jobs_tenant_id", "nipe_jobs", ["tenant_id"])
    op.create_index("ix_nipe_jobs_engagement_id", "nipe_jobs", ["engagement_id"])
    op.create_index("ix_nipe_jobs_status", "nipe_jobs", ["status"])

    op.alter_column(
        "security_findings",
        "scan_job_id",
        existing_type=sa.Integer(),
        nullable=True,
    )
    op.add_column(
        "security_findings",
        sa.Column("nipe_job_id", sa.Integer(), sa.ForeignKey("nipe_jobs.id"), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column(
            "engagement_id",
            sa.Integer(),
            sa.ForeignKey("pentest_engagements.id"),
            nullable=True,
        ),
    )
    op.add_column(
        "security_findings",
        sa.Column("verification_tier", sa.String(length=50), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("specialist_family", sa.String(length=100), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("evidence_bundle", sa.JSON(), nullable=True),
    )
    op.add_column(
        "security_findings",
        sa.Column("external_finding_id", sa.String(length=120), nullable=True),
    )
    op.create_index("ix_security_findings_nipe_job_id", "security_findings", ["nipe_job_id"])
    op.create_index(
        "ix_security_findings_engagement_id", "security_findings", ["engagement_id"]
    )
    op.create_index(
        "ix_security_findings_verification_tier",
        "security_findings",
        ["verification_tier"],
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_verification_tier", table_name="security_findings")
    op.drop_index("ix_security_findings_engagement_id", table_name="security_findings")
    op.drop_index("ix_security_findings_nipe_job_id", table_name="security_findings")
    op.drop_column("security_findings", "external_finding_id")
    op.drop_column("security_findings", "evidence_bundle")
    op.drop_column("security_findings", "specialist_family")
    op.drop_column("security_findings", "verification_tier")
    op.drop_column("security_findings", "engagement_id")
    op.drop_column("security_findings", "nipe_job_id")
    op.execute("DELETE FROM security_findings WHERE scan_job_id IS NULL")
    op.alter_column(
        "security_findings",
        "scan_job_id",
        existing_type=sa.Integer(),
        nullable=False,
    )
    op.drop_index("ix_nipe_jobs_status", table_name="nipe_jobs")
    op.drop_index("ix_nipe_jobs_engagement_id", table_name="nipe_jobs")
    op.drop_index("ix_nipe_jobs_tenant_id", table_name="nipe_jobs")
    op.drop_table("nipe_jobs")
