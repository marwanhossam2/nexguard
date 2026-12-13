"""Small factories shared by backend tests."""

from typing import Iterable, Mapping

from sqlalchemy.orm import Session

from app.core.security import create_access_token, create_refresh_token, get_password_hash
from app.models.permission import Permission
from app.models.role import Role
from app.models.tenant import Tenant
from app.models.user import User

TEST_PASSWORD = "NexGuard-Test-Password-1"
TEST_PASSWORD_HASH = get_password_hash(TEST_PASSWORD)


def create_tenant(db: Session, name: str, slug: str) -> Tenant:
    tenant = Tenant(name=name, slug=slug)
    db.add(tenant)
    db.flush()
    return tenant


def create_role(
    db: Session,
    tenant: Tenant,
    name: str,
    permissions: Mapping[str, Iterable[str]] | None = None,
) -> Role:
    role = Role(name=name, tenant_id=tenant.id)
    db.add(role)
    db.flush()

    for resource, actions in (permissions or {}).items():
        for action in actions:
            db.add(
                Permission(
                    name=f"{action}:{resource}",
                    resource=resource,
                    action=action,
                    role_id=role.id,
                )
            )
    db.flush()
    return role


def create_user(
    db: Session,
    tenant: Tenant,
    role: Role,
    username: str,
    email: str | None = None,
    is_superuser: bool = False,
    is_active: bool = True,
) -> User:
    user = User(
        email=email or f"{username}@nexguard-security.com",
        username=username,
        hashed_password=TEST_PASSWORD_HASH,
        is_active=is_active,
        is_superuser=is_superuser,
        tenant_id=tenant.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    return user


def auth_headers(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.username)}"}


def refresh_headers(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_refresh_token(user.username)}"}


def refresh_payload(user: User) -> dict[str, str]:
    return {"refresh_token": create_refresh_token(user.username)}
