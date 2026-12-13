"""Add TOTP multi-factor authentication fields.

Revision ID: 010_user_mfa
Revises: 009_audit_nullable_tenant
Create Date: 2026-11-18 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "010_user_mfa"
down_revision = "009_audit_nullable_tenant"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("mfa_secret", sa.String(length=64), nullable=True))
    op.add_column(
        "users",
        sa.Column(
            "mfa_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "mfa_secret")
