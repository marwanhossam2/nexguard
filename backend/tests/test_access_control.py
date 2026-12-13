"""Tenant isolation and RBAC tests for the API."""

import pytest

from app.models.audit_log import AuditLog
from app.models.cyber_asset import CyberAsset
from app.models.scan_job import ScanJob
from app.models.scan_observation import ScanObservation
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding
from tests.helpers import (
    auth_headers,
    create_role,
    create_tenant,
    create_user,
)

ALL_RESOURCES = (
    "tenants",
    "users",
    "roles",
    "permissions",
    "assets",
    "scans",
    "findings",
    "audit_logs",
)


def _setup(db):
    tenant_a = create_tenant(db, "Tenant A", "tenant-a")
    tenant_b = create_tenant(db, "Tenant B", "tenant-b")

    analyst_role = create_role(
        db,
        tenant_a,
        "Security Analyst",
        {
            "tenants": {"read"},
            "users": {"read"},
            "assets": {"read", "create", "update", "delete"},
            "scans": {"read", "create"},
            "findings": {"read", "update"},
            "audit_logs": {"read"},
        },
    )
    viewer_role = create_role(db, tenant_a, "Viewer", {"assets": {"read"}})
    admin_role = create_role(
        db, tenant_a, "Organization Admin", {r: {"manage"} for r in ALL_RESOURCES}
    )
    role_b = create_role(
        db,
        tenant_b,
        "Security Analyst",
        {
            "assets": {"read", "create"},
            "scans": {"read", "create"},
            "findings": {"read", "update"},
            "users": {"read"},
            "tenants": {"read"},
        },
    )

    analyst_a = create_user(db, tenant_a, analyst_role, "analyst-a")
    viewer_a = create_user(db, tenant_a, viewer_role, "viewer-a")
    admin_a = create_user(db, tenant_a, admin_role, "admin-a")
    root = create_user(db, tenant_a, admin_role, "root", is_superuser=True)
    analyst_b = create_user(db, tenant_b, role_b, "analyst-b")

    asset_a = CyberAsset(
        name="Asset A",
        asset_type="server",
        network_identifier="192.0.2.10",
        tenant_id=tenant_a.id,
    )
    asset_b = CyberAsset(
        name="Asset B",
        asset_type="server",
        network_identifier="192.0.2.20",
        tenant_id=tenant_b.id,
    )
    db.add_all([asset_a, asset_b])

    target_a = ScanTarget(
        name="Target A",
        target="192.0.2.10",
        authorization_reference="ROE-A",
        tenant_id=tenant_a.id,
    )
    target_b = ScanTarget(
        name="Target B",
        target="192.0.2.20",
        authorization_reference="ROE-B",
        tenant_id=tenant_b.id,
    )
    db.add_all([target_a, target_b])
    db.flush()

    job_a = ScanJob(
        scanner="nmap",
        status="completed",
        target_id=target_a.id,
        requested_by=analyst_a.id,
        authorization_reference="ROE-A",
    )
    job_b = ScanJob(
        scanner="nmap",
        status="completed",
        target_id=target_b.id,
        requested_by=analyst_b.id,
        authorization_reference="ROE-B",
    )
    db.add_all([job_a, job_b])
    db.flush()

    observation_a = ScanObservation(
        job_id=job_a.id,
        host="192.0.2.10",
        port=443,
        protocol="tcp",
        state="open",
        service="https",
    )
    observation_b = ScanObservation(
        job_id=job_b.id,
        host="192.0.2.20",
        port=443,
        protocol="tcp",
        state="open",
        service="https",
    )
    db.add_all([observation_a, observation_b])
    db.flush()

    finding_a = SecurityFinding(
        tenant_id=tenant_a.id,
        scan_job_id=job_a.id,
        observation_id=observation_a.id,
        title="Finding A",
        description="Tenant A exposure",
        source="nmap",
    )
    finding_b = SecurityFinding(
        tenant_id=tenant_b.id,
        scan_job_id=job_b.id,
        observation_id=observation_b.id,
        title="Finding B",
        description="Tenant B exposure",
        source="nmap",
    )
    db.add_all([finding_a, finding_b])

    audit_a = AuditLog(action="login", resource="auth", tenant_id=tenant_a.id)
    audit_b = AuditLog(action="login", resource="auth", tenant_id=tenant_b.id)
    audit_global = AuditLog(action="login", resource="auth", tenant_id=None)
    db.add_all([audit_a, audit_b, audit_global])
    db.commit()

    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "analyst_a": analyst_a,
        "viewer_a": viewer_a,
        "admin_a": admin_a,
        "root": root,
        "analyst_b": analyst_b,
        "role_b": role_b,
        "admin_role_a": admin_role,
        "asset_a": asset_a,
        "asset_b": asset_b,
        "target_b": target_b,
        "job_b": job_b,
        "finding_a": finding_a,
        "finding_b": finding_b,
        "audit_b": audit_b,
    }


@pytest.fixture
def seeded(db_session):
    return _setup(db_session)


def test_assets_are_tenant_scoped(client, seeded):
    headers = auth_headers(seeded["analyst_a"])

    response = client.get("/api/v1/assets/", headers=headers)
    assert response.status_code == 200
    assert [asset["name"] for asset in response.json()] == ["Asset A"]

    assert client.get(
        f"/api/v1/assets/{seeded['asset_b'].id}", headers=headers
    ).status_code == 404
    assert client.put(
        f"/api/v1/assets/{seeded['asset_b'].id}",
        headers=headers,
        json={"name": "Hijacked"},
    ).status_code == 404
    assert client.delete(
        f"/api/v1/assets/{seeded['asset_b'].id}", headers=headers
    ).status_code == 404


def test_asset_writes_cannot_escape_tenant(client, seeded):
    headers = auth_headers(seeded["analyst_a"])

    response = client.post(
        "/api/v1/assets/",
        headers=headers,
        json={
            "name": "Cross-tenant write",
            "asset_type": "server",
            "tenant_id": seeded["tenant_b"].id,
        },
    )
    assert response.status_code == 403

    response = client.post(
        "/api/v1/assets/",
        headers=headers,
        json={
            "name": "Own tenant write",
            "asset_type": "server",
            "tenant_id": seeded["tenant_a"].id,
        },
    )
    assert response.status_code == 201


def test_users_are_tenant_scoped(client, seeded):
    headers = auth_headers(seeded["analyst_a"])

    response = client.get("/api/v1/users/", headers=headers)
    assert response.status_code == 200
    usernames = {user["username"] for user in response.json()}
    assert "analyst-a" in usernames
    assert "analyst-b" not in usernames

    assert client.get(
        f"/api/v1/users/{seeded['analyst_b'].id}", headers=headers
    ).status_code == 404

    admin_headers = auth_headers(seeded["admin_a"])
    assert client.put(
        f"/api/v1/users/{seeded['analyst_b'].id}",
        headers=admin_headers,
        json={"full_name": "Hijacked"},
    ).status_code == 404
    assert client.delete(
        f"/api/v1/users/{seeded['analyst_b'].id}", headers=admin_headers
    ).status_code == 404


def test_user_creation_cannot_escape_tenant_or_escalate(client, seeded):
    headers = auth_headers(seeded["admin_a"])
    base_payload = {
        "email": "new-user@nexguard-security.com",
        "username": "new-user",
        "password": "Strong-Test-Password-1",
        "tenant_id": seeded["tenant_b"].id,
        "role_id": seeded["role_b"].id,
    }

    response = client.post("/api/v1/users/", headers=headers, json=base_payload)
    assert response.status_code == 403

    base_payload["tenant_id"] = seeded["tenant_a"].id
    response = client.post("/api/v1/users/", headers=headers, json=base_payload)
    assert response.status_code == 400  # role from another tenant

    base_payload["role_id"] = seeded["admin_role_a"].id
    base_payload["is_superuser"] = True
    response = client.post("/api/v1/users/", headers=headers, json=base_payload)
    assert response.status_code == 403

    base_payload["is_superuser"] = False
    response = client.post("/api/v1/users/", headers=headers, json=base_payload)
    assert response.status_code == 201


def test_tenants_are_tenant_scoped(client, seeded):
    analyst_headers = auth_headers(seeded["analyst_a"])

    response = client.get("/api/v1/tenants/", headers=analyst_headers)
    assert response.status_code == 200
    assert [tenant["name"] for tenant in response.json()] == ["Tenant A"]

    assert client.get(
        f"/api/v1/tenants/{seeded['tenant_b'].id}", headers=analyst_headers
    ).status_code == 404

    response = client.post(
        "/api/v1/tenants/",
        headers=analyst_headers,
        json={"name": "Tenant C", "slug": "tenant-c"},
    )
    assert response.status_code == 403

    admin_headers = auth_headers(seeded["admin_a"])
    assert client.put(
        f"/api/v1/tenants/{seeded['tenant_b'].id}",
        headers=admin_headers,
        json={"name": "Hijacked"},
    ).status_code == 404
    assert client.put(
        f"/api/v1/tenants/{seeded['tenant_a'].id}",
        headers=admin_headers,
        json={"description": "Updated"},
    ).status_code == 200


def test_roles_and_permissions_are_tenant_scoped(client, seeded):
    admin_headers = auth_headers(seeded["admin_a"])

    response = client.get("/api/v1/roles/", headers=admin_headers)
    assert response.status_code == 200
    role_names = {role["name"] for role in response.json()}
    assert "Security Analyst" in role_names
    assert all(role["tenant_id"] == seeded["tenant_a"].id for role in response.json())

    assert client.get(
        f"/api/v1/roles/{seeded['role_b'].id}", headers=admin_headers
    ).status_code == 404

    response = client.post(
        "/api/v1/roles/",
        headers=admin_headers,
        json={"name": "Cross tenant role", "tenant_id": seeded["tenant_b"].id},
    )
    assert response.status_code == 403

    response = client.get("/api/v1/permissions/", headers=admin_headers)
    assert response.status_code == 200
    role_ids = {
        role["id"] for role in client.get("/api/v1/roles/", headers=admin_headers).json()
    }
    assert all(permission["role_id"] in role_ids for permission in response.json())


def test_audit_logs_are_tenant_scoped(client, seeded):
    headers = auth_headers(seeded["admin_a"])

    response = client.get("/api/v1/audit/", headers=headers)
    assert response.status_code == 200
    logs = response.json()
    assert logs
    assert all(log["tenant_id"] == seeded["tenant_a"].id for log in logs)
    assert all(log["tenant_id"] is not None for log in logs)

    assert client.get(
        f"/api/v1/audit/{seeded['audit_b'].id}", headers=headers
    ).status_code == 404

    root_response = client.get(
        "/api/v1/audit/", headers=auth_headers(seeded["root"])
    )
    assert root_response.status_code == 200
    assert len(root_response.json()) >= 3


def test_scans_and_findings_are_tenant_scoped(client, seeded):
    headers = auth_headers(seeded["analyst_a"])

    targets = client.get("/api/v1/scans/targets", headers=headers)
    assert targets.status_code == 200
    assert [target["name"] for target in targets.json()] == ["Target A"]

    jobs = client.get("/api/v1/scans/jobs", headers=headers)
    assert jobs.status_code == 200
    assert all(job["target_id"] != seeded["target_b"].id for job in jobs.json())

    assert client.get(
        f"/api/v1/scans/jobs/{seeded['job_b'].id}/observations", headers=headers
    ).status_code == 404

    response = client.post(
        "/api/v1/scans/targets",
        headers=headers,
        json={
            "name": "Cross tenant target",
            "target": "192.0.2.30",
            "authorization_reference": "ROE-X",
            "tenant_id": seeded["tenant_b"].id,
        },
    )
    assert response.status_code == 403

    findings = client.get("/api/v1/findings/", headers=headers)
    assert findings.status_code == 200
    assert [finding["title"] for finding in findings.json()] == ["Finding A"]

    assert client.patch(
        f"/api/v1/findings/{seeded['finding_b'].id}",
        headers=headers,
        json={"status": "verified"},
    ).status_code == 404


def test_missing_permissions_are_denied(client, seeded):
    viewer_headers = auth_headers(seeded["viewer_a"])

    assert client.get("/api/v1/assets/", headers=viewer_headers).status_code == 200
    assert client.post(
        "/api/v1/assets/",
        headers=viewer_headers,
        json={
            "name": "Viewer asset",
            "asset_type": "server",
            "tenant_id": seeded["tenant_a"].id,
        },
    ).status_code == 403
    assert client.get("/api/v1/findings/", headers=viewer_headers).status_code == 403
    assert client.patch(
        f"/api/v1/findings/{seeded['finding_a'].id}",
        headers=viewer_headers,
        json={"status": "verified"},
    ).status_code == 403
    assert client.get("/api/v1/roles/", headers=viewer_headers).status_code == 403


def test_superuser_sees_all_tenants(client, seeded):
    headers = auth_headers(seeded["root"])

    assets = client.get("/api/v1/assets/", headers=headers)
    assert assets.status_code == 200
    assert {asset["name"] for asset in assets.json()} == {"Asset A", "Asset B"}

    tenants = client.get("/api/v1/tenants/", headers=headers)
    assert tenants.status_code == 200
    assert {tenant["name"] for tenant in tenants.json()} == {"Tenant A", "Tenant B"}

    users = client.get("/api/v1/users/", headers=headers)
    assert users.status_code == 200
    assert "analyst-b" in {user["username"] for user in users.json()}

    response = client.post(
        "/api/v1/assets/",
        headers=headers,
        json={
            "name": "Asset B by root",
            "asset_type": "server",
            "tenant_id": seeded["tenant_b"].id,
        },
    )
    assert response.status_code == 201
