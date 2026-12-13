"""Seed standard roles and permissions for an existing tenant."""

import argparse
import sys

from app.db.session import SessionLocal
from app.models.tenant import Tenant
from app.services.rbac_seed import seed_tenant_rbac


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-slug", required=True, help="Slug of the tenant to seed")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    db = SessionLocal()
    try:
        tenant = db.query(Tenant).filter(Tenant.slug == args.tenant_slug).first()
        if tenant is None:
            print(f"Tenant '{args.tenant_slug}' not found.", file=sys.stderr)
            return 1

        roles = seed_tenant_rbac(db, tenant.id)
        db.commit()
        print(
            f"Seeded {len(roles)} roles for tenant '{tenant.slug}': "
            + ", ".join(sorted(roles))
        )
        return 0
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
