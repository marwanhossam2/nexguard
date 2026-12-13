"""RBAC seeding tests."""

from app.models.permission import Permission
from app.models.role import Role
from app.services.rbac_seed import seed_tenant_rbac
from tests.helpers import create_tenant


def test_seed_tenant_rbac_is_idempotent(db_session):
    tenant = create_tenant(db_session, "Seed Tenant", "seed-tenant")

    first = seed_tenant_rbac(db_session, tenant.id)
    db_session.commit()
    role_count = db_session.query(Role).filter(Role.tenant_id == tenant.id).count()
    permission_count = (
        db_session.query(Permission)
        .join(Role, Permission.role_id == Role.id)
        .filter(Role.tenant_id == tenant.id)
        .count()
    )

    second = seed_tenant_rbac(db_session, tenant.id)
    db_session.commit()

    assert len(first) == 7
    assert set(first) == set(second)
    assert db_session.query(Role).filter(Role.tenant_id == tenant.id).count() == role_count
    assert (
        db_session.query(Permission)
        .join(Role, Permission.role_id == Role.id)
        .filter(Role.tenant_id == tenant.id)
        .count()
        == permission_count
    )

    admin = second["Organization Admin"]
    actions = {
        (permission.resource, permission.action)
        for permission in db_session.query(Permission)
        .filter(Permission.role_id == admin.id)
        .all()
    }
    assert ("assets", "manage") in actions
    assert ("audit_logs", "manage") in actions
