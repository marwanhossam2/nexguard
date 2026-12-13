"""Idempotent provisioning of the standard NexGuard roles and permissions.

Role definitions follow the project architecture and apply the principle of
least privilege. Running this repeatedly only adds missing roles/permissions.
"""

from typing import Dict, Set

from sqlalchemy.orm import Session

from app.models.permission import Permission
from app.models.role import Role

ALL_RESOURCES = (
    "tenants",
    "users",
    "roles",
    "permissions",
    "assets",
    "scans",
    "findings",
    "pentests",
    "audit_logs",
)

ROLE_DESCRIPTIONS = {
    "Organization Admin": "Manages the organization, users, roles, assets, and security data.",
    "Security Analyst": "Manages assets, authorized scans, and finding triage.",
    "SOC Analyst": "Monitors findings and enriches security context.",
    "GRC Officer": "Reviews governance, risk, and compliance evidence.",
    "Risk Manager": "Assesses risk and tracks corrective actions.",
    "Auditor": "Read-only access for internal and external audits.",
    "Developer": "Reviews findings and remediation guidance.",
}

ROLE_PERMISSIONS: Dict[str, Dict[str, Set[str]]] = {
    "Organization Admin": {resource: {"manage"} for resource in ALL_RESOURCES},
    "Security Analyst": {
        "tenants": {"read"},
        "users": {"read"},
        "assets": {"read", "create", "update"},
        "scans": {"read", "create", "update"},
        "findings": {"read", "update"},
        "pentests": {"read", "create", "update"},
        "audit_logs": {"read"},
    },
    "SOC Analyst": {
        "tenants": {"read"},
        "users": {"read"},
        "assets": {"read"},
        "scans": {"read"},
        "findings": {"read", "update"},
        "pentests": {"read"},
        "audit_logs": {"read"},
    },
    "GRC Officer": {
        "tenants": {"read"},
        "users": {"read"},
        "assets": {"read"},
        "findings": {"read"},
        "pentests": {"read"},
    },
    "Risk Manager": {
        "tenants": {"read"},
        "users": {"read"},
        "assets": {"read"},
        "findings": {"read"},
        "pentests": {"read"},
    },
    "Auditor": {resource: {"read"} for resource in ALL_RESOURCES},
    "Developer": {
        "tenants": {"read"},
        "users": {"read"},
        "assets": {"read"},
        "findings": {"read"},
    },
}


def seed_tenant_rbac(db: Session, tenant_id: int) -> Dict[str, Role]:
    """Create the standard roles and permissions for one tenant."""
    roles: Dict[str, Role] = {}

    for role_name, resources in ROLE_PERMISSIONS.items():
        role = (
            db.query(Role)
            .filter(Role.tenant_id == tenant_id, Role.name == role_name)
            .first()
        )
        if role is None:
            role = Role(
                name=role_name,
                description=ROLE_DESCRIPTIONS.get(role_name),
                tenant_id=tenant_id,
            )
            db.add(role)
            db.flush()

        existing = {
            (permission.resource, permission.action): permission
            for permission in role.permissions
        }
        for resource, actions in resources.items():
            for action in actions:
                permission = existing.get((resource, action))
                if permission is not None:
                    # Re-activate standard permissions without creating duplicates.
                    permission.is_active = True
                    continue
                db.add(
                    Permission(
                        name=f"{action}:{resource}",
                        resource=resource,
                        action=action,
                        description=f"Allows {action} on {resource}",
                        role_id=role.id,
                    )
                )

        roles[role_name] = role

    db.flush()
    return roles
