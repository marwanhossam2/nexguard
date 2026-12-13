"""Authorization tests for scan management endpoints."""

from fastapi.testclient import TestClient

from app.main import app
from app.models.scan_target import ScanTarget
from tests.helpers import auth_headers, create_role, create_tenant, create_user

client = TestClient(app)


def _target_for(db_session, username="scanner-user"):
    tenant = create_tenant(db_session, "Scanner Tenant", f"{username}-tenant")
    role = create_role(
        db_session,
        tenant,
        "Scanner",
        {"scans": {"read", "create"}},
    )
    user = create_user(db_session, tenant, role, username)
    target = ScanTarget(
        name="Authorized test host",
        target="192.0.2.10",
        target_type="host",
        authorization_reference="ROE-2026-002",
        tenant_id=tenant.id,
    )
    db_session.add(target)
    db_session.commit()
    return user, target


def test_list_scan_targets_unauthenticated():
    response = client.get("/api/v1/scans/targets")
    assert response.status_code == 401


def test_create_scan_target_unauthenticated():
    response = client.post(
        "/api/v1/scans/targets",
        json={
            "name": "Authorized test host",
            "target": "192.0.2.10",
            "authorization_reference": "ROE-2026-001",
            "tenant_id": 1,
        },
    )
    assert response.status_code == 401


def test_create_scan_job_unauthenticated():
    response = client.post("/api/v1/scans/jobs", json={"target_id": 1})
    assert response.status_code == 401


def test_create_scan_job_accepts_openvas(client, db_session):
    user, target = _target_for(db_session)

    response = client.post(
        "/api/v1/scans/jobs",
        headers=auth_headers(user),
        json={"target_id": target.id, "scanner": "openvas"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["scanner"] == "openvas"
    assert body["status"] == "pending"
    assert body["authorization_reference"] == "ROE-2026-002"


def test_create_scan_job_rejects_unknown_scanner(client, db_session):
    user, target = _target_for(db_session, username="scanner-other")

    response = client.post(
        "/api/v1/scans/jobs",
        headers=auth_headers(user),
        json={"target_id": target.id, "scanner": "nessus"},
    )

    assert response.status_code == 422
