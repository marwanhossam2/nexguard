from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import (
    ensure_tenant_access,
    require_permission,
    scope_to_tenant,
)
from app.db.session import get_db
from app.models.cyber_asset import CyberAsset
from app.models.security_finding import SecurityFinding
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.cyber_asset import (
    CyberAssetCreate,
    CyberAssetResponse,
    CyberAssetUpdate,
)

router = APIRouter()


@router.post("/", response_model=CyberAssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    asset_in: CyberAssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("assets", "create")),
):
    """Create a new cyber asset in the caller's tenant."""
    tenant = db.query(Tenant).filter(Tenant.id == asset_in.tenant_id).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tenant not found",
        )
    ensure_tenant_access(current_user, asset_in.tenant_id)

    asset = CyberAsset(**asset_in.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/", response_model=List[CyberAssetResponse])
def list_assets(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("assets", "read")),
):
    """List cyber assets visible to the current tenant."""
    query = scope_to_tenant(
        db.query(CyberAsset), CyberAsset, current_user, tenant_id
    )
    return query.offset(skip).limit(limit).all()


@router.get("/{asset_id}", response_model=CyberAssetResponse)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("assets", "read")),
):
    """Get a cyber asset by ID within the current tenant."""
    asset = scope_to_tenant(
        db.query(CyberAsset).filter(CyberAsset.id == asset_id),
        CyberAsset,
        current_user,
    ).first()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )
    return asset


@router.put("/{asset_id}", response_model=CyberAssetResponse)
def update_asset(
    asset_id: int,
    asset_in: CyberAssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("assets", "update")),
):
    """Update a cyber asset within the current tenant."""
    asset = scope_to_tenant(
        db.query(CyberAsset).filter(CyberAsset.id == asset_id),
        CyberAsset,
        current_user,
    ).first()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    update_data = asset_in.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(asset, field, value)

    db.commit()
    db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("assets", "delete")),
):
    """Delete a cyber asset within the current tenant."""
    asset = scope_to_tenant(
        db.query(CyberAsset).filter(CyberAsset.id == asset_id),
        CyberAsset,
        current_user,
    ).first()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    # Preserve finding evidence while removing the asset reference.
    db.query(SecurityFinding).filter(SecurityFinding.asset_id == asset.id).update(
        {SecurityFinding.asset_id: None}, synchronize_session=False
    )

    db.delete(asset)
    db.commit()
    return None
