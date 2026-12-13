"""Persistence helpers for audit records."""

import json
import logging
from typing import Any, Optional, Union

from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models.audit_log import AuditLog

logger = logging.getLogger(__name__)


def record_audit(
    *,
    action: str,
    resource: Optional[str] = None,
    resource_id: Optional[int] = None,
    user_id: Optional[int] = None,
    tenant_id: Optional[int] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[Union[str, dict[str, Any]]] = None,
    db: Optional[Session] = None,
) -> None:
    """Write an audit record without ever failing the caller's request.

    When ``db`` is omitted a short-lived session is used so audit writes are not
    affected by a rollback in the request session.
    """
    owns_session = db is None
    session = db or SessionLocal()
    try:
        if isinstance(details, dict):
            details = json.dumps(details, default=str)

        session.add(
            AuditLog(
                action=action,
                resource=resource,
                resource_id=resource_id,
                user_id=user_id,
                tenant_id=tenant_id,
                ip_address=(ip_address or None) and ip_address[:45],
                user_agent=(user_agent or None) and user_agent[:500],
                details=details,
            )
        )
        session.commit()
    except Exception:  # Audit failures must not break the request.
        session.rollback()
        logger.exception("Failed to write audit log for action=%s resource=%s", action, resource)
    finally:
        if owns_session:
            session.close()
