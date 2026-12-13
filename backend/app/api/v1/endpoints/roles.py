from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import (
    ensure_tenant_access,
    require_permission,
    scope_to_tenant,
)
from app.db.session import get_db
from app.models.role import Role
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.role import RoleCreate, RoleResponse, RoleUpdate

router = APIRouter()


@router.post("/", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
def create_role(
    role_in: RoleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("roles", "create")),
):
    """Create a new role inside the caller's tenant."""
    ensure_tenant_access(current_user, role_in.tenant_id)

    tenant = db.query(Tenant).filter(Tenant.id == role_in.tenant_id).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tenant not found",
        )

    existing = (
        db.query(Role)
        .filter(Role.tenant_id == role_in.tenant_id, Role.name == role_in.name)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role with this name already exists in the tenant",
        )

    role = Role(**role_in.model_dump())
    db.add(role)
    db.commit()
    db.refresh(role)
    return role


@router.get("/", response_model=List[RoleResponse])
def list_roles(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("roles", "read")),
):
    """List roles visible to the current tenant."""
    query = scope_to_tenant(db.query(Role), Role, current_user, tenant_id)
    return query.offset(skip).limit(limit).all()


@router.get("/{role_id}", response_model=RoleResponse)
def get_role(
    role_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("roles", "read")),
):
    """Get a role by ID within the current tenant."""
    role = scope_to_tenant(
        db.query(Role).filter(Role.id == role_id), Role, current_user
    ).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not found",
        )
    return role


@router.put("/{role_id}", response_model=RoleResponse)
def update_role(
    role_id: int,
    role_in: RoleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("roles", "update")),
):
    """Update a role within the current tenant."""
    role = scope_to_tenant(
        db.query(Role).filter(Role.id == role_id), Role, current_user
    ).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not found",
        )

    update_data = role_in.model_dump(exclude_unset=True)
    if "name" in update_data and update_data["name"] != role.name:
        existing = (
            db.query(Role)
            .filter(
                Role.tenant_id == role.tenant_id,
                Role.name == update_data["name"],
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Role with this name already exists in the tenant",
            )

    for field, value in update_data.items():
        setattr(role, field, value)

    db.commit()
    db.refresh(role)
    return role


@router.delete("/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_role(
    role_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("roles", "delete")),
):
    """Delete a role within the current tenant if no users are assigned."""
    role = scope_to_tenant(
        db.query(Role).filter(Role.id == role_id), Role, current_user
    ).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not found",
        )

    assigned_users = db.query(User).filter(User.role_id == role.id).count()
    if assigned_users:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Role is assigned to users and cannot be deleted",
        )

    db.delete(role)
    db.commit()
    return None
