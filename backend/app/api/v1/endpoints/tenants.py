from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.access import require_permission, require_superuser
from app.db.session import get_db
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.tenant import TenantCreate, TenantResponse, TenantUpdate
from app.services.rbac_seed import seed_tenant_rbac

router = APIRouter()


@router.post("/", response_model=TenantResponse, status_code=status.HTTP_201_CREATED)
def create_tenant(
    tenant_in: TenantCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_superuser),
):
    """Create a new tenant and provision its standard roles."""
    existing = db.query(Tenant).filter(Tenant.slug == tenant_in.slug).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tenant with this slug already exists",
        )

    tenant = Tenant(**tenant_in.model_dump())
    db.add(tenant)
    db.flush()
    seed_tenant_rbac(db, tenant.id)
    db.commit()
    db.refresh(tenant)
    return tenant


@router.get("/", response_model=List[TenantResponse])
def list_tenants(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tenants", "read")),
):
    """List tenants visible to the caller."""
    query = db.query(Tenant)
    if current_user.is_superuser:
        if tenant_id is not None:
            query = query.filter(Tenant.id == tenant_id)
    else:
        query = query.filter(Tenant.id == current_user.tenant_id)
    return query.offset(skip).limit(limit).all()


@router.get("/{tenant_id}", response_model=TenantResponse)
def get_tenant(
    tenant_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tenants", "read")),
):
    """Get a tenant by ID when visible to the caller."""
    query = db.query(Tenant).filter(Tenant.id == tenant_id)
    if not current_user.is_superuser:
        query = query.filter(Tenant.id == current_user.tenant_id)
    tenant = query.first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tenant not found",
        )
    return tenant


@router.put("/{tenant_id}", response_model=TenantResponse)
def update_tenant(
    tenant_id: int,
    tenant_in: TenantUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tenants", "update")),
):
    """Update a tenant visible to the caller."""
    query = db.query(Tenant).filter(Tenant.id == tenant_id)
    if not current_user.is_superuser:
        query = query.filter(Tenant.id == current_user.tenant_id)
    tenant = query.first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tenant not found",
        )

    update_data = tenant_in.model_dump(exclude_unset=True)
    if "is_active" in update_data and not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only superusers can change tenant activation",
        )
    if "slug" in update_data and update_data["slug"] != tenant.slug:
        existing = db.query(Tenant).filter(Tenant.slug == update_data["slug"]).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Tenant with this slug already exists",
            )

    for field, value in update_data.items():
        setattr(tenant, field, value)

    db.commit()
    db.refresh(tenant)
    return tenant


@router.delete("/{tenant_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_tenant(
    tenant_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_superuser),
):
    """Delete a tenant. Tenants with users must be emptied first."""
    tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tenant not found",
        )

    active_users = db.query(User).filter(User.tenant_id == tenant.id).count()
    if active_users:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tenant still has users; remove or move them first",
        )

    try:
        db.delete(tenant)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tenant still has dependent records",
        )
    return None
