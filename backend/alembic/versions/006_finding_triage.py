"""Add analyst triage fields to findings.

Revision ID: 006_finding_triage
Revises: 005_security_findings
Create Date: 2026-11-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "006_finding_triage"
down_revision = "005_security_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("security_findings", sa.Column("review_notes", sa.Text(), nullable=True))
    op.add_column("security_findings", sa.Column("reviewed_by", sa.Integer(), nullable=True))
    op.add_column("security_findings", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key(
        "fk_security_findings_reviewed_by_users",
        "security_findings",
        "users",
        ["reviewed_by"],
        ["id"],
    )
    op.create_index("ix_security_findings_reviewed_by", "security_findings", ["reviewed_by"])


def downgrade() -> None:
    op.drop_index("ix_security_findings_reviewed_by", table_name="security_findings")
    op.drop_constraint("fk_security_findings_reviewed_by_users", "security_findings", type_="foreignkey")
    op.drop_column("security_findings", "reviewed_at")
    op.drop_column("security_findings", "reviewed_by")
    op.drop_column("security_findings", "review_notes")