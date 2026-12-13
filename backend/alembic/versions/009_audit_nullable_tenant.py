"""Allow audit records without a tenant for failed authentication attempts.

Revision ID: 009_audit_nullable_tenant
Revises: 008_scan_progress
Create Date: 2026-11-18 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "009_audit_nullable_tenant"
down_revision = "008_scan_progress"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "audit_logs",
        "tenant_id",
        existing_type=sa.Integer(),
        nullable=True,
    )


def downgrade() -> None:
    op.execute("DELETE FROM audit_logs WHERE tenant_id IS NULL")
    op.alter_column(
        "audit_logs",
        "tenant_id",
        existing_type=sa.Integer(),
        nullable=False,
    )
