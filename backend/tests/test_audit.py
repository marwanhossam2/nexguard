"""Audit logging behavior tests."""

import json

import pytest

import app.audit.middleware as audit_middleware
import app.audit.service as audit_service
from app.audit.service import record_audit
from app.core.config import settings
from app.models.audit_log import AuditLog
from tests.helpers import (
    auth_headers,
    create_role,
    create_tenant,
    create_user,
)


@pytest.fixture
def audit_user(db_session):
    tenant = create_tenant(db_session, "Audit Tenant", "audit-tenant")
    admin_role = create_role(
        db_session,
        tenant,
        "Organization Admin",
        {
            "assets": {"manage"},
            "users": {"manage"},
            "tenants": {"read", "update"},
            "findings": {"read"},
            "audit_logs": {"read"},
        },
    )
    viewer_role = create_role(db_session, tenant, "Viewer", {"assets": {"read"}})
    admin = create_user(db_session, tenant, admin_role, "audit-admin")
    viewer = create_user(db_session, tenant, viewer_role, "audit-viewer")
    db_session.commit()
    return {"tenant": tenant, "admin": admin, "viewer": viewer}


def test_record_audit_supports_unattributed_events(db_session):
    record_audit(
        db=db_session,
        action="login",
        resource="auth",
        details={"outcome": "failure", "username": "unknown"},
        ip_address="198.51.100.10",
        user_agent="pytest",
    )

    log = db_session.query(AuditLog).filter(AuditLog.action == "login").one()
    assert log.tenant_id is None
    assert log.user_id is None
    assert json.loads(log.details)["outcome"] == "failure"


def test_middleware_audits_successful_mutations(
    client, db_session, session_factory, audit_user, monkeypatch
):
    monkeypatch.setattr(settings, "AUDIT_LOG_ENABLED", True)
    monkeypatch.setattr(audit_middleware, "SessionLocal", session_factory)
    monkeypatch.setattr(audit_service, "SessionLocal", session_factory)

    response = client.post(
        "/api/v1/assets/",
        headers=auth_headers(audit_user["admin"]),
        json={
            "name": "Audited asset",
            "asset_type": "server",
            "tenant_id": audit_user["tenant"].id,
        },
    )
    assert response.status_code == 201

    db_session.expire_all()
    log = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "create", AuditLog.resource == "assets")
        .one()
    )
    assert log.user_id == audit_user["admin"].id
    assert log.tenant_id == audit_user["tenant"].id
    assert log.ip_address == "testclient"
    assert log.user_agent == "testclient"
    assert json.loads(log.details)["status_code"] == 201
    assert json.loads(log.details)["path"] == "/api/v1/assets/"


def test_middleware_audits_denied_mutations(
    client, db_session, session_factory, audit_user, monkeypatch
):
    monkeypatch.setattr(settings, "AUDIT_LOG_ENABLED", True)
    monkeypatch.setattr(audit_middleware, "SessionLocal", session_factory)
    monkeypatch.setattr(audit_service, "SessionLocal", session_factory)

    response = client.post(
        "/api/v1/assets/",
        headers=auth_headers(audit_user["viewer"]),
        json={
            "name": "Denied asset",
            "asset_type": "server",
            "tenant_id": audit_user["tenant"].id,
        },
    )
    assert response.status_code == 403

    db_session.expire_all()
    log = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "create", AuditLog.resource == "assets")
        .one()
    )
    assert log.user_id == audit_user["viewer"].id
    assert json.loads(log.details)["status_code"] == 403


def test_failed_login_is_audited(client, db_session, audit_user, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_ENABLED", True)

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "audit-admin", "password": "wrong-password"},
    )
    assert response.status_code == 401

    db_session.expire_all()
    log = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "login")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert log is not None
    assert log.tenant_id is None
    assert json.loads(log.details)["outcome"] == "failure"
    assert json.loads(log.details)["username"] == "audit-admin"


def test_successful_login_is_audited(client, db_session, audit_user, monkeypatch):
    from tests.helpers import TEST_PASSWORD

    monkeypatch.setattr(settings, "AUDIT_LOG_ENABLED", True)

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "audit-admin", "password": TEST_PASSWORD},
    )
    assert response.status_code == 200

    db_session.expire_all()
    log = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "login")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert log is not None
    assert log.tenant_id == audit_user["tenant"].id
    assert log.user_id == audit_user["admin"].id
    assert json.loads(log.details)["outcome"] == "success"
