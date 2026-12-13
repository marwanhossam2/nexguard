from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import ensure_tenant_access, require_permission, scope_to_tenant
from app.db.session import get_db
from app.models.scan_job import ScanJob
from app.models.scan_target import ScanTarget
from app.models.user import User
from app.schemas.scan import (
    ScanJobCreate,
    ScanJobResponse,
    ScanTargetCreate,
    ScanTargetResponse,
)
from app.schemas.scan_observation import ScanObservationResponse

router = APIRouter()


@router.post("/targets", response_model=ScanTargetResponse, status_code=status.HTTP_201_CREATED)
def create_scan_target(
    target_in: ScanTargetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scans", "create")),
):
    """Register an explicitly authorized target for future scanning."""
    ensure_tenant_access(current_user, target_in.tenant_id)

    target = ScanTarget(**target_in.model_dump())
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


@router.get("/targets", response_model=List[ScanTargetResponse])
def list_scan_targets(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scans", "read")),
):
    """List scan targets belonging to the current tenant."""
    query = scope_to_tenant(db.query(ScanTarget), ScanTarget, current_user)
    return query.offset(skip).limit(limit).all()


@router.post("/jobs", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED)
def create_scan_job(
    job_in: ScanJobCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scans", "create")),
):
    """Create a pending scan job; execution is handled by a later worker."""
    target = scope_to_tenant(
        db.query(ScanTarget).filter(ScanTarget.id == job_in.target_id),
        ScanTarget,
        current_user,
    ).first()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan target not found")
    if not target.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan target is inactive")

    job = ScanJob(
        scanner=job_in.scanner,
        status="pending",
        progress=10,
        phase="Queued",
        target_id=target.id,
        requested_by=current_user.id,
        authorization_reference=target.authorization_reference,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


@router.get("/jobs", response_model=List[ScanJobResponse])
def list_scan_jobs(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scans", "read")),
):
    """List scan jobs belonging to the current tenant."""
    query = db.query(ScanJob).join(ScanTarget, ScanJob.target_id == ScanTarget.id)
    if not current_user.is_superuser:
        query = query.filter(ScanTarget.tenant_id == current_user.tenant_id)
    return query.offset(skip).limit(limit).all()


@router.get("/jobs/{job_id}/observations", response_model=List[ScanObservationResponse])
def list_scan_observations(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scans", "read")),
):
    """List normalized observations for a scan job in the current tenant."""
    query = (
        db.query(ScanJob)
        .join(ScanTarget, ScanJob.target_id == ScanTarget.id)
        .filter(ScanJob.id == job_id)
    )
    if not current_user.is_superuser:
        query = query.filter(ScanTarget.tenant_id == current_user.tenant_id)
    job = query.first()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    return job.observations
