"""Create the initial NexGuard tenant, standard roles, and administrator.

This is an explicit development/deployment bootstrap command. It does not run
at import time and it never stores a plaintext password in the database.
"""

import argparse
import getpass
import sys

from sqlalchemy.orm import Session

from app.core.security import get_password_hash
from app.db.session import SessionLocal
from app.models.role import Role
from app.models.tenant import Tenant
from app.models.user import User
from app.services.rbac_seed import seed_tenant_rbac

ADMIN_ROLE_NAME = "Organization Admin"


def bootstrap_admin(
    db: Session,
    tenant_name: str,
    tenant_slug: str,
    email: str,
    username: str,
    password: str,
) -> str:
    """Create the initial tenant and administrator, or return an existing user message."""
    existing_user = db.query(User).filter(User.username == username).first()
    if existing_user:
        return f"User '{username}' already exists; no changes made."

    tenant = db.query(Tenant).filter(Tenant.slug == tenant_slug).first()
    if tenant is None:
        tenant = Tenant(name=tenant_name, slug=tenant_slug)
        db.add(tenant)
        db.flush()

    roles = seed_tenant_rbac(db, tenant.id)
    role = roles[ADMIN_ROLE_NAME]

    db.add(
        User(
            email=email,
            username=username,
            hashed_password=get_password_hash(password),
            full_name=None,
            is_active=True,
            is_superuser=True,
            email_verified=True,
            tenant_id=tenant.id,
            role_id=role.id,
        )
    )
    db.commit()
    return f"Created tenant '{tenant.slug}' and administrator '{username}'."


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-name", required=True, help="Real organization name")
    parser.add_argument("--tenant-slug", required=True, help="Unique organization slug")
    parser.add_argument("--email", required=True, help="Real administrator email")
    parser.add_argument("--username", required=True, help="Real administrator username")
    parser.add_argument("--password", help="Password for the initial administrator (prompts securely when omitted)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    password = args.password or getpass.getpass("Initial administrator password: ")
    if not password:
        raise ValueError("Administrator password is required")

    db = SessionLocal()
    try:
        print(
            bootstrap_admin(
                db=db,
                tenant_name=args.tenant_name,
                tenant_slug=args.tenant_slug,
                email=args.email,
                username=args.username,
                password=password,
            )
        )
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
