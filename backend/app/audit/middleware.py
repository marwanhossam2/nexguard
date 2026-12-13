"""HTTP audit middleware.

Every state-changing API request is recorded with the authenticated user,
tenant, client address, user agent, and final HTTP status. Login and token
refresh are audited explicitly inside their endpoints so failed attempts are
captured too.
"""

import json
import logging
from typing import Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.audit.service import record_audit
from app.core.config import settings
from app.core.security import decode_token
from app.db.session import SessionLocal
from app.models.user import User

logger = logging.getLogger(__name__)

AUDITED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EXPLICITLY_AUDITED_PATHS = {
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
}
SERVER_PATHS = {
    "/health",
    "/api/v1/openapi.json",
    "/api/v1/docs",
    "/api/v1/redoc",
}

METHOD_ACTIONS = {
    "POST": "create",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
}


def _resource_for_path(path: str) -> tuple[Optional[str], Optional[int]]:
    parts = [part for part in path.split("/") if part]
    if len(parts) < 3:
        return None, None

    resource = parts[2]
    resource_id: Optional[int] = None
    if len(parts) > 3:
        try:
            resource_id = int(parts[3])
        except ValueError:
            resource_id = None
    return resource, resource_id


def _resolve_actor(request: Request) -> tuple[Optional[int], Optional[int]]:
    """Resolve the caller from the bearer token, if one is present."""
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        return None, None

    payload = decode_token(authorization.split(" ", 1)[1].strip())
    username = payload.get("sub") if payload else None
    if not username:
        return None, None

    session = SessionLocal()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user is None:
            return None, None
        return user.id, user.tenant_id
    except Exception:
        logger.exception("Failed to resolve audit actor")
        return None, None
    finally:
        session.close()


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if (
            not settings.AUDIT_LOG_ENABLED
            or request.method not in AUDITED_METHODS
            or request.url.path in EXPLICITLY_AUDITED_PATHS
            or request.url.path in SERVER_PATHS
        ):
            return await call_next(request)

        try:
            response = await call_next(request)
        except Exception:
            user_id, tenant_id = _resolve_actor(request)
            resource, resource_id = _resource_for_path(request.url.path)
            record_audit(
                action=METHOD_ACTIONS.get(request.method, request.method.lower()),
                resource=resource,
                resource_id=resource_id,
                user_id=user_id,
                tenant_id=tenant_id,
                ip_address=request.client.host if request.client else None,
                user_agent=request.headers.get("user-agent"),
                details={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": 500,
                },
            )
            raise

        user_id, tenant_id = _resolve_actor(request)
        resource, resource_id = _resource_for_path(request.url.path)
        record_audit(
            action=METHOD_ACTIONS.get(request.method, request.method.lower()),
            resource=resource,
            resource_id=resource_id,
            user_id=user_id,
            tenant_id=tenant_id,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            details=json.dumps(
                {
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                }
            ),
        )
        return response
