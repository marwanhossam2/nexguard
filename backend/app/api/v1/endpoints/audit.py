from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.access import require_permission
from app.db.session import get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.audit_log import AuditLogResponse

router = APIRouter()


def _scoped_audit_query(
    db: Session,
    current_user: User,
    tenant_id: int | None = None,
):
    query = db.query(AuditLog)
    if current_user.is_superuser:
        if tenant_id is not None:
            query = query.filter(AuditLog.tenant_id == tenant_id)
        return query
    return query.filter(AuditLog.tenant_id == current_user.tenant_id)


@router.get("/", response_model=List[AuditLogResponse])
def list_audit_logs(
    skip: int = 0,
    limit: int = 100,
    tenant_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("audit_logs", "read")),
):
    """List audit logs visible to the current tenant."""
    query = _scoped_audit_query(db, current_user, tenant_id)
    return (
        query.order_by(AuditLog.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get("/{log_id}", response_model=AuditLogResponse)
def get_audit_log(
    log_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("audit_logs", "read")),
):
    """Get an audit log by ID within the current tenant."""
    log = _scoped_audit_query(db, current_user).filter(AuditLog.id == log_id).first()
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit log not found",
        )
    return log
