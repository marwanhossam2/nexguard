"""Authorization and tenant-scoping helpers shared by API endpoints.

Access control has two independent layers:

* RBAC - a role grants permissions on ``resource``/``action`` pairs.
* Tenant isolation - non-superusers can only see and change their own tenant.

Superusers bypass both layers by design.
"""

from typing import Any, Optional

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Query, Session

from app.core.dependencies import get_current_user
from app.db.session import get_db
from app.models.permission import Permission
from app.models.role import Role
from app.models.user import User

MANAGE_ACTION = "manage"
WILDCARD_ACTION = "*"


def permission_actions(db: Session, user: User, resource: str) -> set[str]:
    """Return the actions granted to the user's active role on a resource."""
    if user.is_superuser:
        return {MANAGE_ACTION}

    role = (
        db.query(Role)
        .filter(Role.id == user.role_id, Role.is_active.is_(True))
        .first()
    )
    if role is None:
        return set()

    permissions = (
        db.query(Permission)
        .filter(
            Permission.role_id == role.id,
            Permission.resource == resource,
            Permission.is_active.is_(True),
        )
        .all()
    )
    return {permission.action for permission in permissions}


def has_permission(db: Session, user: User, resource: str, action: str) -> bool:
    """Check a single permission. ``manage`` and ``*`` imply every action."""
    if user.is_superuser:
        return True
    actions = permission_actions(db, user, resource)
    return action in actions or MANAGE_ACTION in actions or WILDCARD_ACTION in actions


def require_permission(resource: str, action: str):
    """FastAPI dependency factory enforcing a resource/action permission."""

    def checker(
        db: Session = Depends(get_db),
        current_user: User = Depends(get_current_user),
    ) -> User:
        if not has_permission(db, current_user, resource, action):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {action} on {resource}",
            )
        return current_user

    return checker


def require_superuser(
    current_user: User = Depends(get_current_user),
) -> User:
    """FastAPI dependency allowing only superusers."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Superuser privileges required",
        )
    return current_user


def ensure_tenant_access(current_user: User, tenant_id: int) -> None:
    """Reject cross-tenant writes performed by non-superusers."""
    if not current_user.is_superuser and current_user.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant access denied",
        )


def scope_to_tenant(
    query: Query,
    model: Any,
    current_user: User,
    tenant_id: Optional[int] = None,
) -> Query:
    """Restrict a query to the current tenant unless the user is a superuser.

    Superusers may optionally narrow the query to a specific tenant.
    """
    if current_user.is_superuser:
        if tenant_id is not None:
            query = query.filter(model.tenant_id == tenant_id)
        return query
    return query.filter(model.tenant_id == current_user.tenant_id)
