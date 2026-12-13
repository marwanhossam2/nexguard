from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import require_permission, scope_to_tenant
from app.db.session import get_db
from app.models.security_finding import SecurityFinding
from app.models.user import User
from app.schemas.finding import SecurityFindingResponse, SecurityFindingUpdate

router = APIRouter()


@router.get("/", response_model=List[SecurityFindingResponse])
def list_findings(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("findings", "read")),
):
    """List findings for the current tenant."""
    query = scope_to_tenant(db.query(SecurityFinding), SecurityFinding, current_user)
    return (
        query.order_by(SecurityFinding.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.patch("/{finding_id}", response_model=SecurityFindingResponse)
def review_finding(
    finding_id: int,
    finding_in: SecurityFindingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("findings", "update")),
):
    """Apply an analyst review without changing the original evidence."""
    finding = scope_to_tenant(
        db.query(SecurityFinding).filter(SecurityFinding.id == finding_id),
        SecurityFinding,
        current_user,
    ).first()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    update_data = finding_in.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(finding, field, value)
    finding.reviewed_by = current_user.id
    finding.reviewed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(finding)
    return finding
