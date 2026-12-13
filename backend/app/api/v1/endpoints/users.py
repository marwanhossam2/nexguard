from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import (
    ensure_tenant_access,
    require_permission,
    scope_to_tenant,
)
from app.core.security import get_password_hash
from app.db.session import get_db
from app.models.role import Role
from app.models.scan_job import ScanJob
from app.models.security_finding import SecurityFinding
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.user import UserCreate, UserResponse, UserUpdate

router = APIRouter()


def _get_scoped_user(db: Session, user_id: int, current_user: User) -> User:
    user = scope_to_tenant(
        db.query(User).filter(User.id == user_id), User, current_user
    ).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    return user


def _validate_role_for_tenant(db: Session, role_id: int, tenant_id: int) -> Role:
    role = db.query(Role).filter(Role.id == role_id).first()
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role not found",
        )
    if role.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role does not belong to the selected tenant",
        )
    return role


@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    user_in: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users", "create")),
):
    """Create a user inside the caller's tenant."""
    ensure_tenant_access(current_user, user_in.tenant_id)

    if user_in.is_superuser and not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only superusers can create superusers",
        )

    existing_email = db.query(User).filter(User.email == user_in.email).first()
    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists",
        )

    existing_username = db.query(User).filter(User.username == user_in.username).first()
    if existing_username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this username already exists",
        )

    tenant = db.query(Tenant).filter(Tenant.id == user_in.tenant_id).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tenant not found",
        )

    _validate_role_for_tenant(db, user_in.role_id, user_in.tenant_id)

    user = User(
        email=user_in.email,
        username=user_in.username,
        hashed_password=get_password_hash(user_in.password),
        full_name=user_in.full_name,
        is_active=user_in.is_active,
        is_superuser=user_in.is_superuser,
        tenant_id=user_in.tenant_id,
        role_id=user_in.role_id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.get("/", response_model=List[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users", "read")),
):
    """List users visible to the current tenant."""
    query = scope_to_tenant(db.query(User), User, current_user, tenant_id)
    return query.offset(skip).limit(limit).all()


@router.get("/{user_id}", response_model=UserResponse)
def get_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users", "read")),
):
    """Get a user by ID within the current tenant."""
    return _get_scoped_user(db, user_id, current_user)


@router.put("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    user_in: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users", "update")),
):
    """Update a user within the current tenant."""
    user = _get_scoped_user(db, user_id, current_user)

    if user.is_superuser and not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only superusers can modify superusers",
        )

    update_data = user_in.model_dump(exclude_unset=True)

    if "is_superuser" in update_data and not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only superusers can change superuser status",
        )

    if "role_id" in update_data:
        _validate_role_for_tenant(db, update_data["role_id"], user.tenant_id)

    if "email" in update_data and update_data["email"] != user.email:
        existing = db.query(User).filter(User.email == update_data["email"]).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User with this email already exists",
            )

    if "username" in update_data and update_data["username"] != user.username:
        existing = (
            db.query(User).filter(User.username == update_data["username"]).first()
        )
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User with this username already exists",
            )

    if "password" in update_data:
        update_data["hashed_password"] = get_password_hash(update_data.pop("password"))

    for field, value in update_data.items():
        setattr(user, field, value)

    db.commit()
    db.refresh(user)
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users", "delete")),
):
    """Delete a user within the current tenant."""
    user = _get_scoped_user(db, user_id, current_user)

    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own account",
        )
    if user.is_superuser and not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only superusers can delete superusers",
        )

    job_count = db.query(ScanJob).filter(ScanJob.requested_by == user.id).count()
    if job_count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User has scan job history and cannot be deleted",
        )

    db.query(SecurityFinding).filter(SecurityFinding.reviewed_by == user.id).update(
        {SecurityFinding.reviewed_by: None}, synchronize_session=False
    )
    db.delete(user)
    db.commit()
    return None
