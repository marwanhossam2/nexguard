"""Add explainable exposure-risk scoring to findings.

Revision ID: 011_finding_risk_score
Revises: 010_user_mfa
Create Date: 2026-11-18 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "011_finding_risk_score"
down_revision = "010_user_mfa"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "security_findings", sa.Column("risk_score", sa.Integer(), nullable=True)
    )
    op.add_column(
        "security_findings",
        sa.Column("risk_level", sa.String(length=20), nullable=True),
    )
    op.add_column(
        "security_findings", sa.Column("risk_factors", sa.Text(), nullable=True)
    )
    op.create_index(
        "ix_security_findings_risk_level", "security_findings", ["risk_level"]
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_risk_level", table_name="security_findings")
    op.drop_column("security_findings", "risk_factors")
    op.drop_column("security_findings", "risk_level")
    op.drop_column("security_findings", "risk_score")
