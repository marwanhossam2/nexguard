from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Query, Session

from app.core.access import (
    ensure_tenant_access,
    require_permission,
)
from app.db.session import get_db
from app.models.permission import Permission
from app.models.role import Role
from app.models.user import User
from app.schemas.permission import (
    PermissionCreate,
    PermissionResponse,
    PermissionUpdate,
)

router = APIRouter()


def _scoped_permission_query(
    db: Session,
    current_user: User,
    tenant_id: int | None = None,
) -> Query:
    """Permissions have no tenant column; scope them through their role."""
    query = db.query(Permission).join(Role, Permission.role_id == Role.id)
    if current_user.is_superuser:
        if tenant_id is not None:
            query = query.filter(Role.tenant_id == tenant_id)
        return query
    return query.filter(Role.tenant_id == current_user.tenant_id)


@router.post("/", response_model=PermissionResponse, status_code=status.HTTP_201_CREATED)
def create_permission(
    permission_in: PermissionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("permissions", "create")),
):
    """Create a permission for a role inside the caller's tenant."""
    role = db.query(Role).filter(Role.id == permission_in.role_id).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role not found",
        )
    ensure_tenant_access(current_user, role.tenant_id)

    existing = (
        db.query(Permission)
        .filter(
            Permission.role_id == role.id,
            Permission.resource == permission_in.resource,
            Permission.action == permission_in.action,
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permission already exists for this role and resource",
        )

    permission = Permission(**permission_in.model_dump())
    db.add(permission)
    db.commit()
    db.refresh(permission)
    return permission


@router.get("/", response_model=List[PermissionResponse])
def list_permissions(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("permissions", "read")),
):
    """List permissions visible to the current tenant."""
    query = _scoped_permission_query(db, current_user, tenant_id)
    return query.offset(skip).limit(limit).all()


@router.get("/{permission_id}", response_model=PermissionResponse)
def get_permission(
    permission_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("permissions", "read")),
):
    """Get a permission by ID within the current tenant."""
    permission = _scoped_permission_query(db, current_user).filter(
        Permission.id == permission_id
    ).first()
    if not permission:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission not found",
        )
    return permission


@router.put("/{permission_id}", response_model=PermissionResponse)
def update_permission(
    permission_id: int,
    permission_in: PermissionUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("permissions", "update")),
):
    """Update a permission within the current tenant."""
    permission = _scoped_permission_query(db, current_user).filter(
        Permission.id == permission_id
    ).first()
    if not permission:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission not found",
        )

    update_data = permission_in.model_dump(exclude_unset=True)

    new_resource = update_data.get("resource", permission.resource)
    new_action = update_data.get("action", permission.action)
    if (new_resource, new_action) != (permission.resource, permission.action):
        existing = (
            db.query(Permission)
            .filter(
                Permission.role_id == permission.role_id,
                Permission.resource == new_resource,
                Permission.action == new_action,
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Permission already exists for this role and resource",
            )

    for field, value in update_data.items():
        setattr(permission, field, value)

    db.commit()
    db.refresh(permission)
    return permission


@router.delete("/{permission_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_permission(
    permission_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("permissions", "delete")),
):
    """Delete a permission within the current tenant."""
    permission = _scoped_permission_query(db, current_user).filter(
        Permission.id == permission_id
    ).first()
    if not permission:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission not found",
        )

    db.delete(permission)
    db.commit()
    return None
